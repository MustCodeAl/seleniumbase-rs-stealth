use std::fmt;
use std::io;
use std::net::SocketAddr;
#[cfg(feature = "http3")]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::super::tls_server::{DEFAULT_HANDSHAKE_TIMEOUT, EphemeralCa, TlsServerError};
use super::super::wire::WireFormatError;
use crate::domain::proxy::RedactedUrl;

/// How many browser connections are served at once by default.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// The most browser connections [`MitmOptions::max_connections`] accepts.
pub const MAX_CONNECTIONS: usize = 4096;
/// The largest request head (request line and headers) by default, in bytes.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
/// The smallest request-head limit accepted; the HTTP/1 parser needs this much buffer.
pub const MIN_HEADER_BYTES: usize = 8 * 1024;
/// The largest request-head limit accepted.
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// The most header fields in one request by default.
pub const DEFAULT_MAX_HEADERS: usize = 128;
/// The most header fields [`MitmOptions::max_headers`] accepts.
pub const MAX_HEADERS: usize = 1024;
/// The largest request or response body by default, in bytes. Bodies stream; this only cuts a
/// body that grows past it.
pub const DEFAULT_MAX_BODY_BYTES: usize = 512 * 1024 * 1024;
/// How long a browser connection may wait for its next request by default.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the upstream connection (TCP, egress tunnel and TLS) may take by default.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one upstream read may take by default.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a relayed WebSocket may carry no byte in either direction by default.
pub const DEFAULT_WEBSOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// The most bytes a relayed WebSocket carries in each direction by default.
pub const DEFAULT_MAX_WEBSOCKET_BYTES: u64 = 512 * 1024 * 1024;

/// Default negative cooldown after a failed upstream HTTP/3 attempt.
#[cfg(feature = "http3")]
const DEFAULT_MITM_HTTP3_COOLDOWN: Duration = Duration::from_secs(300);

/// Limits and custom inputs of a [`super::MitmProxy`].
///
/// Every field has a builder method; [`super::MitmProxy::start`] checks the bounds named on each.
/// `Debug` shows the limits, the number of extra roots and overrides, and the CA's `Debug`,
/// which never shows a key.
#[derive(Clone)]
pub struct MitmOptions {
    /// Browser connections served at once.
    pub(super) max_connections: usize,
    /// The largest request head, in bytes.
    pub(super) max_header_bytes: usize,
    /// The most header fields in one request.
    pub(super) max_headers: usize,
    /// The largest body in either direction, in bytes.
    pub(super) max_body_bytes: usize,
    /// How long a browser connection may wait for its next request.
    pub(super) idle_timeout: Duration,
    /// How long the browser's TLS handshake may take.
    pub(super) handshake_timeout: Duration,
    /// How long the upstream connection may take.
    pub(super) connect_timeout: Duration,
    /// How long one upstream read may take.
    pub(super) read_timeout: Duration,
    /// How long a relayed WebSocket may carry no byte in either direction.
    pub(super) websocket_idle_timeout: Duration,
    /// The most bytes a relayed WebSocket carries in each direction.
    pub(super) max_websocket_bytes: u64,
    /// DER roots that replace the built-in web roots for upstream verification, when not empty.
    pub(super) upstream_roots: Vec<Vec<u8>>,
    /// Host names the upstream client resolves to fixed addresses.
    pub(super) resolve: Vec<(String, SocketAddr)>,
    /// The CA to issue leaves with, instead of a new one.
    pub(super) ca: Option<Arc<EphemeralCa>>,
    /// Whether loopback, private, link-local and similar addresses may be destinations.
    pub(super) allow_private_destinations: bool,
    /// HTTP/3 upstream policy (`Disabled` by default).
    #[cfg(feature = "http3")]
    pub(super) http3_mode: crate::network::http3::Http3Mode,
    /// Optional override path for the `sbrs-h3d` helper binary.
    #[cfg(feature = "http3")]
    pub(super) http3_helper: Option<PathBuf>,
    /// Negative cooldown applied after a UDP/QUIC/H3 upstream failure.
    #[cfg(feature = "http3")]
    pub(super) http3_cooldown: Duration,
}

impl Default for MitmOptions {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            websocket_idle_timeout: DEFAULT_WEBSOCKET_IDLE_TIMEOUT,
            max_websocket_bytes: DEFAULT_MAX_WEBSOCKET_BYTES,
            upstream_roots: Vec::new(),
            resolve: Vec::new(),
            ca: None,
            allow_private_destinations: false,
            #[cfg(feature = "http3")]
            http3_mode: crate::network::http3::Http3Mode::Disabled,
            #[cfg(feature = "http3")]
            http3_helper: None,
            #[cfg(feature = "http3")]
            http3_cooldown: DEFAULT_MITM_HTTP3_COOLDOWN,
        }
    }
}

impl fmt::Debug for MitmOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("MitmOptions");
        debug
            .field("max_connections", &self.max_connections)
            .field("max_header_bytes", &self.max_header_bytes)
            .field("max_headers", &self.max_headers)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("idle_timeout", &self.idle_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("websocket_idle_timeout", &self.websocket_idle_timeout)
            .field("max_websocket_bytes", &self.max_websocket_bytes)
            .field("upstream_roots", &self.upstream_roots.len())
            .field("resolve", &self.resolve.len())
            .field("ca", &self.ca)
            .field(
                "allow_private_destinations",
                &self.allow_private_destinations,
            );
        #[cfg(feature = "http3")]
        debug
            .field("http3_mode", &self.http3_mode)
            .field("http3_helper", &self.http3_helper)
            .field("http3_cooldown", &self.http3_cooldown);
        debug.finish()
    }
}

impl MitmOptions {
    /// Browser connections served at once, from 1 to [`MAX_CONNECTIONS`]. Clients past it wait
    /// in the listen queue until a connection ends.
    #[must_use]
    pub fn max_connections(mut self, count: usize) -> Self {
        self.max_connections = count;
        self
    }

    /// The largest request head in bytes, from [`MIN_HEADER_BYTES`] to [`MAX_HEADER_BYTES`]. A
    /// larger head is answered `431`.
    #[must_use]
    pub fn max_header_bytes(mut self, bytes: usize) -> Self {
        self.max_header_bytes = bytes;
        self
    }

    /// The most header fields in one request, from 1 to [`MAX_HEADERS`].
    #[must_use]
    pub fn max_headers(mut self, count: usize) -> Self {
        self.max_headers = count;
        self
    }

    /// The largest body in either direction, in bytes, at least 1. A request that announces a
    /// larger body is answered `413`; a body that grows past it is cut and its connection closed.
    #[must_use]
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// How long a browser connection may wait for its next request (and for the head of its
    /// first one) before it is closed. Not zero.
    #[must_use]
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// How long the browser's TLS handshake may take. Not zero.
    #[must_use]
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// How long the upstream connection (TCP, egress tunnel, TLS) may take. Not zero.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// How long one upstream read may take. Not zero.
    #[must_use]
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// How long a relayed WebSocket may carry no byte in either direction before both of its
    /// sides are closed. Not zero. Chrome sends no keep-alive of its own on a WebSocket, so a
    /// site that pings less often than this loses its idle connections.
    #[must_use]
    pub fn websocket_idle_timeout(mut self, timeout: Duration) -> Self {
        self.websocket_idle_timeout = timeout;
        self
    }

    /// The most bytes a relayed WebSocket carries in each direction, at least 1. The read that
    /// crosses the limit is not passed on, and both sides are closed; frames are not read, so a
    /// single frame larger than the limit ends the connection.
    #[must_use]
    pub fn max_websocket_bytes(mut self, bytes: u64) -> Self {
        self.max_websocket_bytes = bytes;
        self
    }

    /// Trusts a DER root for upstream verification. Once one is added, the upstream client
    /// trusts the added roots only, not the built-in web roots: use it for a private site.
    /// Verification is never turned off.
    #[must_use]
    pub fn trust_upstream_root(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.upstream_roots.push(der.into());
        self
    }

    /// Makes the upstream client resolve `host` to `addr`. The port of `addr` is ignored: the
    /// request's own port is used, as the browser asked for it.
    ///
    /// An address that is loopback, private or otherwise internal is refused like any other
    /// answer, unless [`MitmOptions::allow_private_destinations`] is on.
    #[must_use]
    pub fn resolve(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
        self.resolve.push((host.into(), addr));
        self
    }

    /// Lets requests go to loopback, private, link-local, shared (carrier-grade NAT), multicast
    /// and reserved addresses, the cloud metadata addresses, and to `localhost`. Off by default.
    ///
    /// Chrome never resolves a name it gives a proxy, so only this proxy can tell that a page
    /// is asking for the machine's own services or for the local network. With the switch off,
    /// a direct proxy (no egress) connects to public addresses only: it checks every address a
    /// name resolves to and connects to the checked address itself, so a DNS answer that
    /// changes between a check and the connection gains nothing, and it refuses literal internal
    /// addresses and `localhost` names with an empty `502`. Through an egress the names are
    /// resolved on the egress's side, so only the literal addresses and `localhost` names are
    /// refused.
    ///
    /// Turn it on for a site on the local network, a test server on loopback, or addresses named
    /// with [`MitmOptions::resolve`] that are internal. Everything the browser loads can then
    /// reach those addresses: do it only for a browser that loads nothing else.
    #[must_use]
    pub fn allow_private_destinations(mut self, allow: bool) -> Self {
        self.allow_private_destinations = allow;
        self
    }

    /// Issues the leaves with `ca` instead of a CA made for this proxy alone. The CA's key stays
    /// in memory; sharing it shares the pin Chrome trusts.
    #[must_use]
    pub fn ca(mut self, ca: Arc<EphemeralCa>) -> Self {
        self.ca = Some(ca);
        self
    }

    /// Configures the upstream HTTP/3 policy (`Disabled`, `AltSvc`, `PreferHttp3`, or
    /// `StrictHttp3`) while keeping the browser-to-MITM leg over TCP (`--disable-quic`).
    #[cfg(feature = "http3")]
    #[must_use]
    pub fn http3_mode(mut self, mode: crate::network::http3::Http3Mode) -> Self {
        self.http3_mode = mode;
        self
    }

    /// Enables or disables opportunistic `Alt-Svc` HTTP/3 upgrades on the upstream leg
    /// (`true` -> `Http3Mode::AltSvc`, `false` -> `Http3Mode::Disabled`).
    #[cfg(feature = "http3")]
    #[must_use]
    pub fn http3_alt_svc(mut self, enabled: bool) -> Self {
        self.http3_mode = if enabled {
            crate::network::http3::Http3Mode::AltSvc
        } else {
            crate::network::http3::Http3Mode::Disabled
        };
        self
    }

    /// Overrides the `sbrs-h3d` helper executable path used by the upstream HTTP/3 leg.
    #[cfg(feature = "http3")]
    #[must_use]
    pub fn http3_helper(mut self, path: impl Into<PathBuf>) -> Self {
        self.http3_helper = Some(path.into());
        self
    }

    /// Sets how long an upstream origin remains in negative HTTP/3 cooldown after a UDP/QUIC/H3
    /// failure in `AltSvc` or `PreferHttp3` mode (default: 300 seconds).
    #[cfg(feature = "http3")]
    #[must_use]
    pub fn http3_cooldown(mut self, cooldown: Duration) -> Self {
        self.http3_cooldown = cooldown;
        self
    }

    #[cfg(feature = "http3")]
    pub(crate) fn is_http3_default(&self) -> bool {
        self.http3_mode == crate::network::http3::Http3Mode::Disabled && self.http3_helper.is_none()
    }

    /// Checks the documented bounds.
    pub(super) fn validate(&self) -> Result<(), MitmError> {
        let problem = if !(1..=MAX_CONNECTIONS).contains(&self.max_connections) {
            Some("max_connections must be from 1 to MAX_CONNECTIONS")
        } else if !(MIN_HEADER_BYTES..=MAX_HEADER_BYTES).contains(&self.max_header_bytes) {
            Some("max_header_bytes must be from MIN_HEADER_BYTES to MAX_HEADER_BYTES")
        } else if !(1..=MAX_HEADERS).contains(&self.max_headers) {
            Some("max_headers must be from 1 to MAX_HEADERS")
        } else if self.max_body_bytes == 0 {
            Some("max_body_bytes must be at least 1")
        } else if self.max_websocket_bytes == 0 {
            Some("max_websocket_bytes must be at least 1")
        } else if [
            self.idle_timeout,
            self.handshake_timeout,
            self.connect_timeout,
            self.read_timeout,
            self.websocket_idle_timeout,
        ]
        .contains(&Duration::ZERO)
        {
            Some("a timeout must not be zero")
        } else if self.resolve.iter().any(|(host, _)| host.trim().is_empty()) {
            Some("a resolve override needs a host name")
        } else {
            None
        };
        problem.map_or(Ok(()), |reason| Err(MitmError::InvalidOptions(reason)))
    }
}

/// Why the proxy could not start, swap its upstream, or serve one request.
///
/// The per-request variants are what the proxy logs when it refuses; the browser only ever sees
/// an empty status (`407`, `400`, `403`, `404`, `413`, `431` or `502`). No variant carries a
/// token, a credential, a header value or key material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MitmError {
    /// The loopback listener could not be bound.
    #[error("the loopback listener cannot be bound: {0}")]
    Bind(#[source] io::Error),
    /// The CA, the TLS server context or a browser handshake failed. A client SNI that names
    /// another host than the `CONNECT` target is [`TlsServerError::SniMismatch`].
    #[error("the TLS side of the proxy failed: {0}")]
    Tls(#[from] TlsServerError),
    /// [`MitmOptions`] break one of their documented bounds.
    #[error("invalid MITM options: {0}")]
    InvalidOptions(&'static str),
    /// The system random generator failed to make a token.
    #[error("the system random generator failed")]
    Random,
    /// The upstream client cannot be built from the profile.
    #[error("the upstream client cannot be built: {0}")]
    Upstream(#[from] WireFormatError),
    /// The egress cannot be used by the upstream client.
    #[error("the egress cannot be used: {0}")]
    Egress(&'static str),
    /// A request came without the proxy token, or with a wrong one.
    #[error("the proxy credentials are missing or wrong")]
    Unauthorized,
    /// A `CONNECT` or absolute-form target cannot be intercepted, so it is refused.
    #[error("the target cannot be intercepted: {0}")]
    BadTarget(&'static str),
    /// The target is a local, private or reserved address, or a `localhost` name, and
    /// [`MitmOptions::allow_private_destinations`] is off.
    #[error("the destination is not allowed: {0}")]
    ForbiddenDestination(&'static str),
    /// A connection or request cannot be intercepted, so it is refused instead of tunnelled.
    #[error("the request cannot be intercepted: {0}")]
    NotIntercepted(&'static str),
    /// The `Host` header of a request does not name its `CONNECT` target.
    #[error("the Host header does not name the CONNECT target")]
    HostMismatch,
    /// A request asks for a protocol upgrade in a malformed way: `Connection: upgrade` without
    /// `Upgrade`, `Upgrade` without `Connection: upgrade`, or a WebSocket handshake that is not
    /// a bodiless HTTP/1.1 `GET`.
    #[error("the upgrade request is malformed: {0}")]
    MalformedUpgrade(&'static str),
    /// A request announced a body larger than the limit.
    #[error("the body is larger than {limit} bytes")]
    BodyTooLarge {
        /// The limit in force.
        limit: usize,
    },
    /// The request's `User-Agent` claims another Chrome major than the profile was measured as.
    #[error(
        "the request claims Chrome {browser}, but the profile is Chrome {measured}; run the capture tools again"
    )]
    VersionMismatch {
        /// The major version the user agent claims.
        browser: u32,
        /// The major version the profile was measured as.
        measured: u32,
    },
    /// The upstream request failed (connection, egress, certificate, timeout).
    #[error("the upstream request to {url} failed: {kind}")]
    UpstreamRequest {
        url: RedactedUrl,
        /// What failed, in words; never the upstream error's own text.
        kind: &'static str,
    },
}

/// Counts of what the proxy did since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MitmStats {
    /// Browser connections accepted.
    pub connections: u64,
    /// `CONNECT` tunnels whose TLS was ended by the proxy.
    pub tunnels: u64,
    /// Requests answered `407`.
    pub unauthorized: u64,
    /// Targets, handshakes and requests refused.
    pub refused: u64,
    /// Requests answered by the upstream.
    pub forwarded: u64,
    /// Requests answered `502` because the upstream failed.
    pub upstream_errors: u64,
    /// WebSocket handshakes the upstream accepted, whose bytes the proxy then relayed; each is
    /// counted in `forwarded` too.
    pub websockets: u64,
    /// Loads of the priming page ([`super::MitmProxy::prime_url`]), answered by the proxy itself.
    pub primed: u64,
}
