//! The limits and the plumbing of an [`HttpSession`](super::HttpSession): timeouts, body and redirect
//! bounds, the rate limit, the event sink, the trust store and the resolver entries.
//!
//! Every field has a default that is safe on the open web and a setter that takes a custom value.
//! [`HttpSessionOptions::validate`] refuses a value outside the documented range before a client exists.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::error::HttpError;
use crate::network::http3::Http3Mode;
use crate::session::ledger::events::{EventSink, NoopEventSink};

/// How long one request may take in all, redirects included, unless told otherwise.
pub use crate::network::DEFAULT_TIMEOUT;
/// The longest total time per request [`HttpSessionOptions::validate`] accepts.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(3600);
/// How long a connection may take to open, unless told otherwise.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest response body read into memory unless told otherwise, after decompression.
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// The largest response body [`HttpSessionOptions::validate`] accepts as a limit.
pub const MAX_BODY_LIMIT: usize = 1024 * 1024 * 1024;
/// The largest request body sent unless told otherwise.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
/// How many redirects are followed, as in a browser.
pub const DEFAULT_MAX_REDIRECTS: usize = 10;
/// The most redirects [`HttpSessionOptions::validate`] accepts as a limit.
pub const MAX_REDIRECT_LIMIT: usize = 30;
/// Default negative cooldown after an HTTP/3 transport failure before retrying UDP/QUIC.
pub const DEFAULT_HTTP3_COOLDOWN: Duration = Duration::from_secs(300);
/// The most paced sites kept at once; past it the table starts over.
pub use crate::session::pace::MAX_PACED_SITES;

/// The time source of the scrape layer, seconds since the Unix epoch; the session reads the time
/// through it, so a test can move it.
pub use crate::session::driver::Clock;
pub(super) use crate::session::driver::system_clock;

/// Which redirect destination hosts [`HttpSession`](super::HttpSession) is allowed to follow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RedirectTargetPolicy {
    /// Follows any valid `http` or `https` redirect target, including loopback and private
    /// addresses (browser-compatible default).
    #[default]
    AllowAll,
    /// Refuses redirects targeting `localhost`, `.localhost`, loopback, RFC 1918 private ranges,
    /// link-local, CGNAT (`100.64.0.0/10`), unspecified, multicast, unique-local (`fc00::/7`),
    /// documentation/reserved, or IPv4-mapped IPv6 non-public addresses.
    PublicOnly,
}

/// The limits and plumbing of an HTTP session.
///
/// ```
/// use std::time::Duration;
/// use seleniumbase_rs_stealth::session::HttpSessionOptions;
///
/// let options = HttpSessionOptions::new()
///     .timeout(Duration::from_secs(20))
///     .max_body_bytes(8 * 1024 * 1024)
///     .max_redirects(5)
///     .rate_limit(2, Duration::from_secs(1));
/// assert!(options.validate().is_ok());
/// ```
#[derive(Clone)]
pub struct HttpSessionOptions {
    pub(super) timeout: Duration,
    pub(super) connect_timeout: Duration,
    pub(super) max_body_bytes: usize,
    pub(super) max_request_bytes: usize,
    pub(super) max_redirects: usize,
    pub(super) follow_redirects: bool,
    pub(super) redirect_target_policy: RedirectTargetPolicy,
    pub(super) rate_limit: Option<(usize, Duration)>,
    pub(super) sink: Arc<dyn EventSink>,
    pub(super) trust_roots: Vec<Vec<u8>>,
    pub(super) root_cert_der: Option<PathBuf>,
    pub(super) resolve: Vec<(String, SocketAddr)>,
    pub(super) bypass: Vec<String>,
    pub(super) direct_behind_browser_proxy: bool,
    pub(super) installed_major: Option<u32>,
    pub(crate) http3_mode: Http3Mode,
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
            .field("redirect_target_policy", &self.redirect_target_policy)
            .field("rate_limit", &self.rate_limit)
            .field("trust_roots", &self.trust_roots.len())
            .field("resolve", &self.resolve.len())
            .field("bypass", &self.bypass)
            .field(
                "direct_behind_browser_proxy",
                &self.direct_behind_browser_proxy,
            )
            .field("installed_major", &self.installed_major)
            .field("http3_mode", &self.http3_mode)
            .field("http3_cooldown", &self.http3_cooldown)
            .finish_non_exhaustive()
    }
}

impl HttpSessionOptions {
    /// The defaults: [`DEFAULT_TIMEOUT`], [`DEFAULT_MAX_BODY_BYTES`], [`DEFAULT_MAX_REDIRECTS`]
    /// redirects followed, no rate limit, no events, the system trust roots.
    #[must_use]
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            follow_redirects: true,
            redirect_target_policy: RedirectTargetPolicy::AllowAll,
            rate_limit: None,
            sink: Arc::new(NoopEventSink),
            trust_roots: Vec::new(),
            root_cert_der: None,
            resolve: Vec::new(),
            bypass: Vec::new(),
            direct_behind_browser_proxy: false,
            installed_major: None,
            http3_mode: Http3Mode::Disabled,
            http3_cooldown: DEFAULT_HTTP3_COOLDOWN,
            clock: system_clock(),
        }
    }

    /// How long one request may take in all, redirects included.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How long a connection may take to open. A value above the timeout of the request is cut
    /// to it.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// The largest response body read into memory, counted after decompression. A longer one
    /// fails the request with [`HttpError::BodyTooLarge`].
    #[must_use]
    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.max_body_bytes = limit;
        self
    }

    /// The largest request body a request may carry.
    #[must_use]
    pub fn max_request_bytes(mut self, limit: usize) -> Self {
        self.max_request_bytes = limit;
        self
    }

    /// How many redirects one request follows before it fails with
    /// [`HttpError::TooManyRedirects`].
    #[must_use]
    pub fn max_redirects(mut self, limit: usize) -> Self {
        self.max_redirects = limit;
        self
    }

    /// Whether redirects are followed. Off, a `3xx` answer is the reply (its `Set-Cookie` is
    /// still stored).
    #[must_use]
    pub fn follow_redirects(mut self, follow: bool) -> Self {
        self.follow_redirects = follow;
        self
    }

    /// Controls which redirect target hosts are allowed when following `3xx` responses.
    ///
    /// Defaults to [`RedirectTargetPolicy::AllowAll`]. Use [`RedirectTargetPolicy::PublicOnly`]
    /// when fetching untrusted URLs to block redirects toward loopback, `localhost`, or private
    /// networks.
    #[must_use]
    pub fn redirect_target_policy(mut self, policy: RedirectTargetPolicy) -> Self {
        self.redirect_target_policy = policy;
        self
    }

    /// At most `calls` requests to one site (a registrable domain) in `window`, every redirect
    /// hop counted. The limit is per site, not global.
    #[must_use]
    pub fn rate_limit(mut self, calls: usize, window: Duration) -> Self {
        self.rate_limit = Some((calls, window));
        self
    }

    /// Where the events of the session go.
    #[must_use]
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = sink;
        self
    }

    /// Adds an extra DER-encoded root certificate to trust alongside the bundled `WebPKI` roots
    /// across HTTP/1.1, HTTP/2, and HTTP/3. Verification stays on: this is how a private or test
    /// CA root is trusted.
    #[must_use]
    pub fn trust_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.trust_roots.push(der.into());
        self
    }

    /// Adds multiple DER-encoded root certificates to trust alongside the bundled `WebPKI` roots.
    #[must_use]
    pub fn trust_roots<I, B>(mut self, roots: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        self.trust_roots.extend(roots.into_iter().map(Into::into));
        self
    }

    /// An extra DER-encoded root certificate file path loaded for HTTP/1.1, HTTP/2, and HTTP/3
    /// requests.
    #[must_use]
    pub fn root_cert_der(mut self, path: impl Into<PathBuf>) -> Self {
        self.root_cert_der = Some(path.into());
        self
    }

    /// Enables opportunistic HTTP/3 upgrades when an origin advertises `h3` via `Alt-Svc`.
    ///
    /// Off by default (`Http3Mode::Disabled`). Passing `true` selects [`Http3Mode::AltSvc`],
    /// and `false` selects [`Http3Mode::Disabled`]. Explicit
    /// `HttpRequest::protocol(WireProtocol::Http3)` always stays strict HTTP/3.
    #[must_use]
    pub fn http3_alt_svc(mut self, enabled: bool) -> Self {
        self.http3_mode = if enabled {
            Http3Mode::AltSvc
        } else {
            Http3Mode::Disabled
        };
        self
    }

    /// Selects the HTTP/3 policy for `https://` requests (`Disabled`, `AltSvc`, `PreferHttp3`, or
    /// `StrictHttp3`).
    #[must_use]
    pub fn http3_mode(mut self, mode: Http3Mode) -> Self {
        self.http3_mode = mode;
        self
    }

    /// Sets how long an origin stays in negative HTTP/3 cooldown after a UDP/QUIC/H3 failure in
    /// `AltSvc` or `PreferHttp3` mode (default: 300 seconds).
    #[must_use]
    pub fn http3_cooldown(mut self, cooldown: Duration) -> Self {
        self.http3_cooldown = cooldown;
        self
    }

    /// Resolves `host` to `addr` without asking DNS, as `curl --resolve` does. The TLS server name
    /// stays `host`.
    #[must_use]
    pub fn resolve(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
        self.resolve.push((host.into(), addr));
        self
    }

    /// A host that skips the proxy, in the notation of a `no_proxy` list (`example.com`,
    /// `.example.com`). Only the egress of a session uses it.
    #[must_use]
    pub fn bypass(mut self, host: impl Into<String>) -> Self {
        self.bypass.push(host.into());
        self
    }

    /// Says that the browser-wide proxy of the page's browser (a MITM proxy without an egress,
    /// say) leaves directly, so that [`HttpSession::from_page`](super::HttpSession::from_page)
    /// may build a session without an egress for it. Off by default: a page does not show a
    /// browser-wide proxy, and a session that silently went direct would send the page's cookies
    /// from this machine's own address, so `from_page` refuses with [`HttpError::BrowserProxy`]
    /// unless it is given the egress the proxy really leaves through.
    #[must_use]
    pub fn browser_proxy_exits_directly(mut self, direct: bool) -> Self {
        self.direct_behind_browser_proxy = direct;
        self
    }

    /// The major version of the Chrome installed on this machine. A session refuses to start when
    /// it differs from the measured one: the measurement is stale.
    #[must_use]
    pub fn installed_chrome_major(mut self, major: u32) -> Self {
        self.installed_major = Some(major);
        self
    }

    /// The source of the time. The default reads the system clock.
    #[must_use]
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Checks every limit against its documented range.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Options`] naming the first value out of range.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_valid_and_named() {
        let options = HttpSessionOptions::new();
        assert!(options.validate().is_ok());
        assert_eq!(options.timeout, DEFAULT_TIMEOUT);
        assert_eq!(options.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
        assert_eq!(options.max_redirects, DEFAULT_MAX_REDIRECTS);
        assert!(options.follow_redirects);
        assert_eq!(
            options.redirect_target_policy,
            RedirectTargetPolicy::AllowAll
        );
        assert!(options.rate_limit.is_none());
        let hardened =
            HttpSessionOptions::new().redirect_target_policy(RedirectTargetPolicy::PublicOnly);
        assert_eq!(
            hardened.redirect_target_policy,
            RedirectTargetPolicy::PublicOnly
        );
    }

    #[test]
    fn every_limit_out_of_range_is_refused() {
        let bad = [
            HttpSessionOptions::new().timeout(Duration::ZERO),
            HttpSessionOptions::new().timeout(MAX_TIMEOUT + Duration::from_secs(1)),
            HttpSessionOptions::new().connect_timeout(Duration::ZERO),
            HttpSessionOptions::new().connect_timeout(MAX_TIMEOUT + Duration::from_secs(1)),
            HttpSessionOptions::new().max_body_bytes(0),
            HttpSessionOptions::new().max_body_bytes(MAX_BODY_LIMIT + 1),
            HttpSessionOptions::new().max_request_bytes(MAX_BODY_LIMIT + 1),
            HttpSessionOptions::new().max_redirects(MAX_REDIRECT_LIMIT + 1),
            HttpSessionOptions::new().rate_limit(1, Duration::ZERO),
        ];
        for options in bad {
            assert!(
                matches!(options.validate(), Err(HttpError::Options(_))),
                "{options:?}"
            );
        }
    }

    #[test]
    fn the_edges_of_the_ranges_are_accepted() {
        let options = HttpSessionOptions::new()
            .timeout(MAX_TIMEOUT)
            .connect_timeout(MAX_TIMEOUT)
            .max_body_bytes(MAX_BODY_LIMIT)
            .max_request_bytes(0)
            .max_redirects(0)
            .follow_redirects(false)
            .rate_limit(0, Duration::from_millis(1));
        assert!(options.validate().is_ok());
    }

    #[test]
    fn the_debug_view_hides_the_resolver_addresses_and_the_store() {
        let options =
            HttpSessionOptions::new().resolve("a.test", "127.0.0.1:8443".parse().expect("addr"));
        let shown = format!("{options:?}");
        assert!(!shown.contains("127.0.0.1"), "{shown}");
        assert!(shown.contains("resolve: 1"), "{shown}");
    }

    #[test]
    fn the_system_clock_reads_a_plausible_time() {
        let now = (system_clock())();
        assert!((1_704_067_200..7_258_118_400).contains(&now), "{now}");
    }

    #[test]
    fn http3_options_configure_mode_cooldown_and_legacy_alt_svc() {
        let defaults = HttpSessionOptions::new();
        assert_eq!(defaults.http3_mode, Http3Mode::Disabled);
        assert_eq!(defaults.http3_cooldown, DEFAULT_HTTP3_COOLDOWN);

        let legacy = HttpSessionOptions::new().http3_alt_svc(true);
        assert_eq!(legacy.http3_mode, Http3Mode::AltSvc);
        assert_eq!(legacy.http3_alt_svc(false).http3_mode, Http3Mode::Disabled);

        let custom = HttpSessionOptions::new()
            .http3_mode(Http3Mode::PreferHttp3)
            .http3_cooldown(Duration::from_secs(45));
        assert_eq!(custom.http3_mode, Http3Mode::PreferHttp3);
        assert_eq!(custom.http3_cooldown, Duration::from_secs(45));
        let shown = format!("{custom:?}");
        assert!(shown.contains("PreferHttp3"), "{shown}");
    }
}
