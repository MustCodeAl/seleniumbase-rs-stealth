//! Limits and auto-defaulting policies for [`MitmProxy`](super::MitmProxy).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::super::policy::{Http3Policy, NetworkAccess, QuicMitmPolicy};
use super::super::tls_server::{DEFAULT_HANDSHAKE_TIMEOUT, EphemeralCa};

pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const MAX_CONNECTIONS: usize = 4096;
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MIN_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 128;
pub const MAX_HEADERS: usize = 1024;
pub const DEFAULT_MAX_BODY_BYTES: usize = 512 * 1024 * 1024;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_WEBSOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_MAX_WEBSOCKET_BYTES: u64 = 512 * 1024 * 1024;

/// Limits and policy controls for [`super::MitmProxy`].
#[derive(Clone)]
pub struct MitmOptions {
    pub(super) max_connections: usize,
    pub(super) max_header_bytes: usize,
    pub(super) max_headers: usize,
    pub(super) max_body_bytes: usize,
    pub(super) idle_timeout: Duration,
    pub(super) handshake_timeout: Duration,
    pub(super) connect_timeout: Duration,
    pub(super) read_timeout: Duration,
    pub(super) websocket_idle_timeout: Duration,
    pub(super) max_websocket_bytes: u64,
    pub(super) upstream_roots: Vec<Vec<u8>>,
    pub(super) resolve: Vec<(String, SocketAddr)>,
    pub(super) ca: Option<Arc<EphemeralCa>>,
    pub(super) network_access: NetworkAccess,
    pub(super) http3: Http3Policy,
    pub(super) quic_mitm: QuicMitmPolicy,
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
            network_access: NetworkAccess::PublicOnly,
            http3: Http3Policy::Auto,
            quic_mitm: QuicMitmPolicy::Auto,
        }
    }
}

impl fmt::Debug for MitmOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MitmOptions")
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
            .field("network_access", &self.network_access)
            .field("http3", &self.http3)
            .field("quic_mitm", &self.quic_mitm)
            .finish()
    }
}

impl MitmOptions {
    /// Creates default MITM options (auto HTTP/3, auto QUIC MITM, SSRF-safe `PublicOnly`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets maximum concurrent browser connections.
    #[must_use]
    pub fn max_connections(mut self, count: usize) -> Self {
        self.max_connections = count;
        self
    }

    /// Sets maximum request header size in bytes.
    #[must_use]
    pub fn max_header_bytes(mut self, bytes: usize) -> Self {
        self.max_header_bytes = bytes;
        self
    }

    /// Sets maximum number of headers per request.
    #[must_use]
    pub fn max_headers(mut self, count: usize) -> Self {
        self.max_headers = count;
        self
    }

    /// Sets maximum request/response body size in bytes.
    #[must_use]
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Sets idle keep-alive timeout on browser connections.
    #[must_use]
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Sets browser-side TLS handshake timeout.
    #[must_use]
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets upstream TCP/TLS/QUIC connect timeout.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets upstream response read timeout.
    #[must_use]
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Sets idle timeout for relayed WebSocket tunnels.
    #[must_use]
    pub fn websocket_idle_timeout(mut self, timeout: Duration) -> Self {
        self.websocket_idle_timeout = timeout;
        self
    }

    /// Sets per-direction byte limit for relayed WebSocket tunnels.
    #[must_use]
    pub fn max_websocket_bytes(mut self, bytes: u64) -> Self {
        self.max_websocket_bytes = bytes;
        self
    }

    /// Controls destination IP/hostname access (default: [`NetworkAccess::PublicOnly`]).
    #[must_use]
    pub fn network_access(mut self, access: NetworkAccess) -> Self {
        self.network_access = access;
        self
    }

    /// Controls upstream HTTP/3 negotiation (default: [`Http3Policy::Auto`]).
    #[must_use]
    pub fn http3(mut self, policy: Http3Policy) -> Self {
        self.http3 = policy;
        self
    }

    /// Controls browser-side QUIC/HTTP/3 interception (default: [`QuicMitmPolicy::Auto`]).
    #[must_use]
    pub fn quic_mitm(mut self, policy: QuicMitmPolicy) -> Self {
        self.quic_mitm = policy;
        self
    }

    /// Adds a DER trust anchor for upstream verification.
    #[must_use]
    pub fn add_upstream_root(mut self, der: Vec<u8>) -> Self {
        self.upstream_roots.push(der);
        self
    }

    /// Alias for [`Self::add_upstream_root`].
    #[must_use]
    pub fn trust_upstream_root(self, der: Vec<u8>) -> Self {
        self.add_upstream_root(der)
    }

    /// Pins a DNS hostname to a fixed socket address.
    #[must_use]
    pub fn resolve(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
        self.resolve.push((host.into(), addr));
        self
    }

    /// Supplies a pre-generated [`EphemeralCa`].
    #[must_use]
    pub fn ca(mut self, ca: Arc<EphemeralCa>) -> Self {
        self.ca = Some(ca);
        self
    }

    /// Validates all numeric bounds, timeouts, and DNS pin hosts.
    pub(super) fn validate(&self) -> Result<(), super::MitmError> {
        use super::MitmError::InvalidOptions;
        if !(1..=MAX_CONNECTIONS).contains(&self.max_connections) {
            return Err(InvalidOptions("max_connections out of bounds"));
        }
        if !(MIN_HEADER_BYTES..=MAX_HEADER_BYTES).contains(&self.max_header_bytes) {
            return Err(InvalidOptions("max_header_bytes out of bounds"));
        }
        if !(1..=MAX_HEADERS).contains(&self.max_headers) {
            return Err(InvalidOptions("max_headers out of bounds"));
        }
        if self.max_body_bytes == 0 {
            return Err(InvalidOptions("max_body_bytes must be at least 1"));
        }
        if self.idle_timeout.is_zero() {
            return Err(InvalidOptions("idle_timeout must be non-zero"));
        }
        if self.handshake_timeout.is_zero() {
            return Err(InvalidOptions("handshake_timeout must be non-zero"));
        }
        if self.connect_timeout.is_zero() {
            return Err(InvalidOptions("connect_timeout must be non-zero"));
        }
        if self.read_timeout.is_zero() {
            return Err(InvalidOptions("read_timeout must be non-zero"));
        }
        if self.websocket_idle_timeout.is_zero() {
            return Err(InvalidOptions("websocket_idle_timeout must be non-zero"));
        }
        if self.max_websocket_bytes == 0 {
            return Err(InvalidOptions("max_websocket_bytes must be at least 1"));
        }
        if self.resolve.iter().any(|(host, _)| host.trim().is_empty()) {
            return Err(InvalidOptions("resolve host must not be empty"));
        }
        Ok(())
    }
}
