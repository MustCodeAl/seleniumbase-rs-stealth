//! Limits and auto-defaulting policies for [`HttpSession`](super::HttpSession).

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::error::HttpError;
use crate::network::policy::{Http3Policy, NetworkAccess};
use crate::session::ledger::events::{EventSink, NoopEventSink};

pub use crate::network::DEFAULT_TIMEOUT;
pub const MAX_TIMEOUT: Duration = Duration::from_secs(3600);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BODY_LIMIT: usize = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_REDIRECTS: usize = 10;
pub const MAX_REDIRECT_LIMIT: usize = 30;
pub const DEFAULT_HTTP3_COOLDOWN: Duration = Duration::from_secs(300);
pub use crate::session::driver::Clock;
pub(super) use crate::session::driver::system_clock;
pub use crate::session::pace::MAX_PACED_SITES;

/// Limits and policy plumbing for [`HttpSession`](super::HttpSession).
#[derive(Clone)]
pub struct HttpSessionOptions {
    pub(super) timeout: Duration,
    pub(super) connect_timeout: Duration,
    pub(super) max_body_bytes: usize,
    pub(super) max_request_bytes: usize,
    pub(super) max_redirects: usize,
    pub(super) follow_redirects: bool,
    pub(super) network_access: NetworkAccess,
    pub(super) rate_limit: Option<(usize, Duration)>,
    pub(super) sink: Arc<dyn EventSink>,
    pub(super) trust_roots: Vec<Vec<u8>>,
    pub(super) root_cert_der: Option<PathBuf>,
    pub(super) resolve: Vec<(String, SocketAddr)>,
    pub(super) bypass: Vec<String>,
    pub(super) direct_behind_browser_proxy: bool,
    pub(super) installed_major: Option<u32>,
    pub(crate) http3: Http3Policy,
    pub(crate) http3_cooldown: Duration,
    pub(super) clock: Clock,
}

impl Default for HttpSessionOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for HttpSessionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSessionOptions")
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_redirects", &self.max_redirects)
            .field("follow_redirects", &self.follow_redirects)
            .field("network_access", &self.network_access)
            .field("rate_limit", &self.rate_limit)
            .field("trust_roots", &self.trust_roots.len())
            .field("resolve", &self.resolve.len())
            .field("bypass", &self.bypass)
            .field(
                "direct_behind_browser_proxy",
                &self.direct_behind_browser_proxy,
            )
            .field("installed_major", &self.installed_major)
            .field("http3", &self.http3)
            .field("http3_cooldown", &self.http3_cooldown)
            .finish_non_exhaustive()
    }
}

impl HttpSessionOptions {
    /// Creates defaults: auto HTTP/3, SSRF-safe [`NetworkAccess::PublicOnly`], 30s timeout,
    /// 64 MiB body cap, and 10 redirects.
    #[must_use]
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            follow_redirects: true,
            network_access: NetworkAccess::PublicOnly,
            rate_limit: None,
            sink: Arc::new(NoopEventSink),
            trust_roots: Vec::new(),
            root_cert_der: None,
            resolve: Vec::new(),
            bypass: Vec::new(),
            direct_behind_browser_proxy: false,
            installed_major: None,
            http3: Http3Policy::Auto,
            http3_cooldown: DEFAULT_HTTP3_COOLDOWN,
            clock: system_clock(),
        }
    }

    /// Sets the total per-request timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Limits the TCP and TLS handshake phase (clamped to `timeout`, at most one hour).
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets maximum decompressed response body size.
    #[must_use]
    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.max_body_bytes = limit;
        self
    }

    /// Sets maximum request body size.
    #[must_use]
    pub fn max_request_bytes(mut self, limit: usize) -> Self {
        self.max_request_bytes = limit;
        self
    }

    /// Sets maximum redirect hops followed.
    #[must_use]
    pub fn max_redirects(mut self, limit: usize) -> Self {
        self.max_redirects = limit;
        self
    }

    /// Enables or disables automatic redirect following.
    #[must_use]
    pub fn follow_redirects(mut self, follow: bool) -> Self {
        self.follow_redirects = follow;
        self
    }

    /// Controls allowed redirect destination IP ranges and hosts (default: [`NetworkAccess::PublicOnly`]).
    #[must_use]
    pub fn network_access(mut self, access: NetworkAccess) -> Self {
        self.network_access = access;
        self
    }

    /// Sets a per-site rate limit.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.rate_limit = Some((calls, window));
        self
    }

    /// Attaches a session event sink.
    #[must_use]
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = sink;
        self
    }

    /// Adds a DER-encoded custom root CA certificate.
    #[must_use]
    pub fn trust_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.trust_roots.push(der.into());
        self
    }

    /// Adds multiple DER-encoded custom root CA certificates.
    #[must_use]
    pub fn trust_roots<I, B>(mut self, roots: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        self.trust_roots.extend(roots.into_iter().map(Into::into));
        self
    }

    /// Adds a DER-encoded root CA certificate from a file path.
    #[must_use]
    pub fn root_cert_der(mut self, path: impl Into<PathBuf>) -> Self {
        self.root_cert_der = Some(path.into());
        self
    }

    /// Controls HTTP/3 negotiation (default: [`Http3Policy::Auto`]).
    #[must_use]
    pub fn http3(mut self, policy: Http3Policy) -> Self {
        self.http3 = policy;
        self
    }

    /// Sets negative HTTP/3 cooldown duration after a QUIC transport failure.
    #[must_use]
    pub fn http3_cooldown(mut self, cooldown: Duration) -> Self {
        self.http3_cooldown = cooldown;
        self
    }

    /// Pins `host` to `addr` without DNS lookup.
    #[must_use]
    pub fn resolve(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
        self.resolve.push((host.into(), addr));
        self
    }

    /// Adds a host pattern that bypasses the egress proxy.
    #[must_use]
    pub fn bypass(mut self, host: impl Into<String>) -> Self {
        self.bypass.push(host.into());
        self
    }

    /// Indicates that the browser's MITM/local proxy exits directly without an egress.
    #[must_use]
    pub fn browser_proxy_exits_directly(mut self, direct: bool) -> Self {
        self.direct_behind_browser_proxy = direct;
        self
    }

    /// Records the installed Chrome major version for coherence validation.
    #[must_use]
    pub fn installed_chrome_major(mut self, major: u32) -> Self {
        self.installed_major = Some(major);
        self
    }

    /// Overrides the session clock (for deterministic tests).
    #[must_use]
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Validates all configured limits.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Options`] when a timeout, body cap, redirect cap, or rate-limit window
    /// falls outside its allowed range.
    pub fn validate(&self) -> Result<(), HttpError> {
        let problem = if self.timeout.is_zero() || self.timeout > MAX_TIMEOUT {
            Some("timeout must be above zero and at most an hour")
        } else if self.connect_timeout.is_zero() || self.connect_timeout > MAX_TIMEOUT {
            Some("connect_timeout must be above zero and at most an hour")
        } else if self.max_body_bytes == 0 || self.max_body_bytes > MAX_BODY_LIMIT {
            Some("max_body_bytes must be from 1 to 1 GiB")
        } else if self.max_request_bytes > MAX_BODY_LIMIT {
            Some("max_request_bytes must be at most 1 GiB")
        } else if self.max_redirects > MAX_REDIRECT_LIMIT {
            Some("max_redirects must be at most 30")
        } else if self.rate_limit.is_some_and(|(_, window)| window.is_zero()) {
            Some("the rate_limit window must be above zero")
        } else {
            None
        };
        problem.map_or(Ok(()), |reason| Err(HttpError::Options(reason)))
    }
}
