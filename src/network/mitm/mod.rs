//! The MITM proxy: a loopback forward proxy that ends the browser's TLS and replays each request
//! with the profile's fingerprint.
//!
//! [`MitmProxy::start`] binds `127.0.0.1` on a port the system picks and serves Chrome as its HTTP
//! proxy. For each `CONNECT` it:
//!
//! 1. requires `Proxy-Authorization: Basic` with the proxy's random 128-bit token, compared in
//!    constant time, and answers `407` otherwise. Chrome gets the token from `ProxyAuth` over
//!    `Fetch.authRequired`, so it never appears on Chrome's command line;
//! 2. refuses a target it cannot intercept with an empty `502` and closes the connection. Nothing
//!    is ever tunnelled blind: a tunnel whose first bytes are neither a TLS handshake for the
//!    `CONNECT` host nor a plain-text WebSocket handshake (`ws://`, see [WebSocket](#websocket))
//!    is closed;
//! 3. answers `200` and ends the browser's TLS with a leaf of the ephemeral CA for exactly the
//!    `CONNECT` host (ALPN `http/1.1`; the SNI must name the same host);
//! 4. reads each request, drops the hop-by-hop and proxy headers, keeps Chrome's header order,
//!    adds the HTTP/2-only `priority` header from the measured table, and sends the request
//!    upstream through the impersonating client (measured `ClientHello`, HTTP/2 start and header
//!    spelling), with certificate verification on;
//! 5. streams the answer back without buffering it whole. An upstream failure, a certificate
//!    the upstream client does not trust included, is an empty `502`.
//!
//! An absolute-form `http://` request is checked the same way and forwarded without `CONNECT`.
//!
//! # What Chrome must be told
//!
//! [`MitmProxy::configure_launch`] sets the proxy and adds [`MitmProxy::launch_args`]: the
//! `--ignore-certificate-errors-spki-list` switch with the leaf pin only (never the CA pin),
//! `--proxy-bypass-list=<-loopback>` so loopback hosts go through the proxy too, and
//! `--disable-quic`. Chrome trusts any chain that carries the pinned key, so the pin is safe only
//! while every connection of that profile ends here; without the last two switches a loopback
//! server or a QUIC connection would reach Chrome directly.
//!
//! # Bounds
//!
//! Connections ([`MitmOptions::max_connections`], 256 by default; further clients wait in the
//! listen queue), the request head ([`MitmOptions::max_header_bytes`] and
//! [`MitmOptions::max_headers`]), each body in either direction
//! ([`MitmOptions::max_body_bytes`]), the idle time of a connection waiting for its next request
//! ([`MitmOptions::idle_timeout`]), the browser's TLS handshake, the upstream connect and read
//! phases, and a relayed WebSocket's idle time and bytes in each direction
//! ([`MitmOptions::websocket_idle_timeout`], [`MitmOptions::max_websocket_bytes`]) all have
//! limits.
//!
//! # Destinations
//!
//! A page must not be able to use the proxy to reach the machine itself or its network. A direct
//! proxy (no egress) connects only to public addresses: a name is resolved by the proxy, every
//! internal address in the answer (loopback, private, link-local, carrier-grade NAT, multicast,
//! reserved, cloud metadata, and the IPv6 forms that wrap them) is dropped, and the connection
//! goes to one of the addresses that passed, so DNS rebinding has nothing to swap. Literal
//! addresses and `localhost` names are refused at the `CONNECT` or in the request line, with or
//! without an egress. [`MitmOptions::allow_private_destinations`] turns the rule off.
//!
//! # Hot-swappable upstream
//!
//! [`MitmProxy::swap_proxy`] and [`MitmProxy::swap_wire_format`] build the new upstream client
//! first and then replace the old one; requests already under way finish on the old one and the
//! listener, its port and the browser's open connections stay.
//!
//! # WebSocket
//!
//! A `wss://` connection reaches the proxy as a `CONNECT` whose TLS the proxy ends, followed by the
//! RFC 6455 opening handshake (`GET` with `Upgrade: websocket` and `Connection: Upgrade`). The
//! handshake passes the same checks as any request (token, destination, `Host`, user agent) and
//! goes upstream over HTTP/1.1 with the measured WebSocket `ClientHello` (Chrome offers only
//! `http/1.1` there, so its JA4 differs from the ordinary one), in the browser's header order with
//! the hop-by-hop fields dropped except the `Connection: Upgrade` and `Upgrade: websocket` pair,
//! which the proxy writes itself. The upstream's `101 Switching Protocols` is relayed as it is;
//! checking `Sec-WebSocket-Accept` stays with the browser. From then on the proxy copies bytes in
//! both directions without reading frames, until a side closes, the connection has carried no byte
//! for [`MitmOptions::websocket_idle_timeout`], one direction has carried more than
//! [`MitmOptions::max_websocket_bytes`], or the proxy stops; then both sides are shut down.
//!
//! A `ws://` connection reaches the proxy as a `CONNECT` too (measured on Chrome 155: to port 80
//! when the URL names none), but the tunnel then carries the opening handshake in plain text, with
//! the same fields in the same order. The proxy reads the tunnel's first bytes: a TLS handshake is
//! ended as above; `GET ` is read as HTTP/1.1, and a WebSocket handshake in it takes exactly the
//! path of a `wss://` one (the same checks, `Host` against the `CONNECT` target, the same header
//! rewrite, bounds and relay), sent upstream as `http://` over a plain connection, so no
//! `ClientHello` is involved. Any other plain-text request is refused with an empty `502` (`400`
//! for half an upgrade) and the tunnel closed, and bytes that start neither way close it
//! unanswered: plain text is relayed only after an upgrade the upstream accepted, as for `wss://`.
//! Through an egress, the plain handshake leaves the way the upstream client sends any `http://`
//! request, so an HTTP egress has to relay the upgrade itself; a `ws://` WebSocket through an
//! egress is not tested.
//!
//! A custom profile's WebSocket connections send the measured WebSocket hello of its base browser.
//! A profile without a measured WebSocket hello gets an empty `502` for every handshake, `ws://`
//! included.
//!
//! # The priming page
//!
//! Chrome gets the token over `Fetch.authRequired`, which `ProxyAuth` answers for the requests of
//! a tab. A WebSocket's `CONNECT` never reaches it: measured on Chrome 155 (headless), a WebSocket
//! that is the first request through the proxy gets the `407` and is not retried with the token,
//! so it fails, and `Fetch.enable` on the browser target sees nothing of it either. Credentials
//! Chrome was given are kept in a cache that every tab of the browser context shares, and are sent
//! with each later `CONNECT`, a WebSocket's included (measured: one tab's navigation, then another
//! tab's first-request WebSocket goes through). A browser context created later does not share
//! the default context's cache (measured as well).
//!
//! So the proxy owns one page, [`MitmProxy::prime_url`]: `https://` [`PRIME_HOST`] and a random
//! path. After the token check, a `GET` of exactly that is answered by the proxy itself with an
//! empty page that is never cached. Any other request for that host (another path, the browser's
//! `favicon.ico`) gets an empty `404`; nothing for that host goes upstream, and no event is
//! emitted. [`MitmProxy::configure_launch`] makes the priming page the start page, so
//! `Browser::launch` loads it in the first tab (through the `407` and `ProxyAuth`) before it
//! returns, and from then on a WebSocket may be a new tab's first request. A context created with
//! [`MitmProxy::browser_proxy`] takes the credentials the same way, by loading the priming page in
//! its first tab. The priming URL holds no token, and the token still reaches Chrome only through
//! `ProxyAuth`.
//!
//! # Not intercepted
//!
//! Every protocol upgrade other than WebSocket (`h2c`, `TLS/1.2`, a list of protocols) is refused
//! with an empty `502`, and a request that only half asks for one (`Connection: upgrade` without
//! `Upgrade`, `Upgrade` without `Connection: upgrade`, a method other than `GET`, a body) with an
//! empty `400`. A WebSocket handshake outside a `CONNECT` tunnel (an absolute-form `http://`
//! request, which Chrome never sends for `ws://`) is refused with an empty `502`. QUIC is off in
//! Chrome, so there is no HTTP/3. Requests whose `User-Agent` claims a Chrome major other than
//! the profile's are refused, because the measured TLS and HTTP/2 would contradict the header.
//!
//! # HTTP/1.1 origins
//!
//! Before preparing headers for an unseen direct HTTPS origin, the proxy probes the origin's TLS
//! ALPN (`h2` vs `http/1.1`) and remembers the negotiated protocol per origin. An HTTP/1.1-only
//! origin never receives an HTTP/2 `priority` header, not even on its first request; through an
//! upstream egress proxy, unseen origins start on the conservative HTTP/1.1 leg so `priority` never
//! leaks and promote to HTTP/2 once an HTTP/2 response is seen. On HTTP/1.1 the header names take
//! the measured spelling; a name outside the measured lists keeps the lower case the browser leg
//! delivers.
//!
//! # Secrets
//!
//! The token, the `Proxy-Authorization` value, the egress credentials, leaf certificates and keys
//! never reach `Debug`, `Display`, logs, events or files. Logs carry redacted URLs and egress keys.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use seleniumbase_rs_stealth::network::WireFormat;
//! use seleniumbase_rs_stealth::network::mitm::{MitmOptions, MitmProxy};
//! use seleniumbase_rs::sb_cdp::{Browser, LaunchOptions};
//! use seleniumbase_rs_stealth::session::ledger::events::NoopEventSink;
//! use seleniumbase_rs::browser::config::Browser as BrowserName;
//!
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let profile = WireFormat::measured(BrowserName::Chrome)?;
//! let mitm = MitmProxy::start(profile, None, MitmOptions::default(), Arc::new(NoopEventSink))
//!     .await?;
//! let options = mitm.configure_launch(LaunchOptions::builder().build()?)?;
//! let browser = Browser::launch(options).await?;
//! let page = browser.new_page_at("https://example.com/").await?;
//! # drop(page);
//! browser.close().await?;
//! mitm.shutdown(Duration::from_secs(5)).await;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod body;
mod connect;
pub(crate) mod destination;
mod firefox_policy;
mod forward;
mod options;
mod sniff;
mod upstream;
#[cfg(feature = "http3")]
mod upstream_http3;
mod websocket;

pub use firefox_policy::{FirefoxMitmFiles, FirefoxMitmPolicy};
pub use options::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADERS, DEFAULT_MAX_WEBSOCKET_BYTES,
    DEFAULT_READ_TIMEOUT, DEFAULT_WEBSOCKET_IDLE_TIMEOUT, MAX_CONNECTIONS, MAX_HEADER_BYTES,
    MAX_HEADERS, MIN_HEADER_BYTES, MitmError, MitmOptions, MitmStats,
};

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use btls::ssl::SslAcceptor;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use self::connect::ProxyCredentials;
use self::upstream::{Upstream, UpstreamSlot};
use super::tls_server::{self, ALPN_HTTP1, EphemeralCa};
use super::wire::WireFormat;
use crate::domain::events::{EventSink, SessionEvent};
use crate::domain::proxy::{ProxyKey, ProxyRoute, Secret};
use crate::sync::locked;
use seleniumbase_rs::common::shutdown::{cleanup_within, spawn_cleanup, timeout_from_env};
use seleniumbase_rs::sb_cdp::{LaunchOptions, Page, Proxy};
#[cfg(feature = "webdriver")]
use seleniumbase_rs::{
    AuthAction, AuthCredentials, BidiNetworkEvent, BrowserSession, InterceptGuard, InterceptPhase,
    RequestId,
};
use seleniumbase_rs::{BrowserConfig, SeleniumBaseError};

/// The user name the browser gives the proxy; the proxy's token is the password.
pub const PROXY_USER: &str = "sb";
/// The host of the proxy's priming page ([`MitmProxy::prime_url`]). Under `.invalid` (RFC 6761),
/// so it never names a real site.
pub const PRIME_HOST: &str = "sb-mitm.invalid";
/// The Chrome switch that removes the implicit bypass of loopback hosts, so `localhost` and
/// `127.0.0.1` go through the proxy as well.
pub const PROXY_EVERYTHING_ARG: &str = "--proxy-bypass-list=<-loopback>";
/// The Chrome switch that turns QUIC off, so every connection is TCP through the proxy.
pub const DISABLE_QUIC_ARG: &str = "--disable-quic";

/// Random bytes in a proxy token: 128 bits.
const TOKEN_BYTES: usize = 16;
/// What the proxy URL starts with.
const PROXY_SCHEME: &str = "http";

/// The live counters behind [`MitmStats`].
#[derive(Debug, Default)]
struct Counters {
    connections: AtomicU64,
    tunnels: AtomicU64,
    unauthorized: AtomicU64,
    refused: AtomicU64,
    forwarded: AtomicU64,
    upstream_errors: AtomicU64,
    websockets: AtomicU64,
    primed: AtomicU64,
}

impl Counters {
    /// Adds one to `counter`.
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts now.
    fn snapshot(&self) -> MitmStats {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        MitmStats {
            connections: read(&self.connections),
            tunnels: read(&self.tunnels),
            unauthorized: read(&self.unauthorized),
            refused: read(&self.refused),
            forwarded: read(&self.forwarded),
            upstream_errors: read(&self.upstream_errors),
            websockets: read(&self.websockets),
            primed: read(&self.primed),
        }
    }
}

/// What every connection task shares.
struct Shared {
    /// Issues the leaf of each `CONNECT` host.
    ca: Arc<EphemeralCa>,
    /// The TLS server context of the browser leg (ALPN `http/1.1`).
    acceptor: SslAcceptor,
    /// The expected `Proxy-Authorization`.
    credentials: ProxyCredentials,
    /// The client requests leave through.
    upstream: UpstreamSlot,
    /// The limits.
    options: MitmOptions,
    /// Where request and egress events go.
    sink: Arc<dyn EventSink>,
    /// What happened so far.
    counters: Counters,
    /// The path of the priming page on [`PRIME_HOST`]: `/` and 128 random bits in hex.
    prime_path: String,
}

/// The state behind every clone of a [`MitmProxy`].
struct Inner {
    /// What the connection tasks share.
    shared: Arc<Shared>,
    /// The bound loopback address.
    addr: SocketAddr,
    /// `http://sb:<token>@127.0.0.1:<port>`.
    spec: Secret,
    /// The random proxy password token for `BiDi` `network.continueWithAuth`.
    token: Secret,
    /// The same, parsed, for a browser context.
    browser_proxy: Proxy,
    /// Tells the accept loop and the connections to stop.
    stop: watch::Sender<bool>,
    /// The accept loop; it owns every connection task.
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        let Some(task) = locked(&self.task).take() else {
            return;
        };
        let abort = task.abort_handle();
        if !spawn_cleanup(finish(task, timeout_from_env())) {
            abort.abort();
        }
    }
}

/// A loopback MITM proxy for one Chrome profile.
///
/// Clones share one listener. It stops with [`MitmProxy::shutdown`], or when the last clone is
/// dropped (the stop then runs through `common::shutdown::spawn_cleanup`, so
/// `drain_cleanups` waits for it). Either way the accept loop and every connection task end:
/// they all belong to the loop, which is aborted when the grace period runs out.
#[doc(alias = "TlsSpoofingProxy")]
#[derive(Clone)]
pub struct MitmProxy {
    inner: Arc<Inner>,
}

impl fmt::Debug for MitmProxy {
    /// Shows the address, the profile, the egress key and the counts; never the token.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let upstream = self.inner.shared.upstream.current();
        f.debug_struct("MitmProxy")
            .field("addr", &self.inner.addr)
            .field("profile", &upstream.profile_source())
            .field("egress", &upstream.egress_key())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl MitmProxy {
    /// Binds `127.0.0.1` on a port the system picks and starts serving.
    ///
    /// Requests leave with `profile`'s TLS, HTTP/2 and header spelling, through `egress` when one
    /// is given. Each answered request is reported to `sink` as a redacted
    /// [`SessionEvent::Request`]; each egress change as [`SessionEvent::ProxyRotated`].
    ///
    /// # Errors
    ///
    /// [`MitmError::InvalidOptions`] when `options` break a bound, [`MitmError::Tls`] when the CA
    /// or the TLS context cannot be made, [`MitmError::Upstream`] or [`MitmError::Egress`] when
    /// the upstream client cannot be built, [`MitmError::Bind`] when the port cannot be bound,
    /// [`MitmError::Random`] when no token can be drawn.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn start(
        profile: WireFormat,
        egress: Option<ProxyRoute>,
        options: MitmOptions,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self, MitmError> {
        options.validate()?;
        let ca = match &options.ca {
            Some(ca) => Arc::clone(ca),
            None => Arc::new(EphemeralCa::generate()?),
        };
        let acceptor = tls_server::acceptor(&[ALPN_HTTP1])?;
        let upstream = UpstreamSlot::new(Upstream::build(profile, egress, &options)?);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(MitmError::Bind)?;
        let addr = listener.local_addr().map_err(MitmError::Bind)?;
        let token = random_token()?;
        let prime_path = format!("/{}", random_hex()?);
        let spec = Secret::new(format!(
            "{PROXY_SCHEME}://{PROXY_USER}:{}@{addr}",
            token.expose()
        ));
        let browser_proxy = Proxy::parse(spec.expose())
            .map_err(|_error| MitmError::InvalidOptions("the proxy address does not parse"))?;
        let shared = Arc::new(Shared {
            ca,
            acceptor,
            credentials: ProxyCredentials::new(PROXY_USER, &token),
            upstream,
            options,
            sink,
            counters: Counters::default(),
            prime_path,
        });
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(connect::run(listener, Arc::clone(&shared), stopped));
        tracing::debug!(%addr, "MITM proxy listening");
        Ok(Self {
            inner: Arc::new(Inner {
                shared,
                addr,
                spec,
                token,
                browser_proxy,
                stop,
                task: Mutex::new(Some(task)),
            }),
        })
    }

    /// The address of the proxy's priming page: `https://` [`PRIME_HOST`] and a path of 128
    /// random bits drawn when the proxy started.
    ///
    /// The proxy answers a `GET` of it itself, with an empty page that is never cached, and sends
    /// nothing for that host upstream (any other request for it gets an empty `404`). Loading it is
    /// how a browser context takes the proxy's credentials before its first WebSocket: Chrome hands
    /// the token over only when a tab's request meets the `407`, and a WebSocket's own `CONNECT` is
    /// not such a request (see the module documentation). [`MitmProxy::configure_launch`] makes it
    /// the start page; a context created with [`MitmProxy::browser_proxy`] loads it in its first
    /// tab.
    ///
    /// The path holds no token and is not a secret, but it cannot be guessed, so a page that was
    /// not given it only ever sees the `404`.
    #[must_use]
    pub fn prime_url(&self) -> String {
        format!("https://{PRIME_HOST}{}", self.inner.shared.prime_path)
    }

    /// The loopback port the proxy listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.inner.addr.port()
    }

    /// The ephemeral CA signing intercepted loopback TLS leaves.
    #[must_use]
    pub fn ca(&self) -> &EphemeralCa {
        &self.inner.shared.ca
    }

    /// Builds a Mozilla Enterprise [`FirefoxMitmPolicy`] trusting this proxy's ephemeral CA.
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::Tls`] if the CA certificate cannot be PEM-encoded.
    pub fn firefox_mitm_policy(&self) -> Result<FirefoxMitmPolicy, MitmError> {
        Ok(FirefoxMitmPolicy::from_ca(&self.inner.shared.ca)?)
    }

    /// Configures a Firefox [`BrowserConfig`] to route through this MITM proxy over WebDriver
    /// `BiDi` without embedding credentials in the proxy URL (which Firefox preferences reject).
    ///
    /// Pair this with [`Self::firefox_mitm_policy`] (written to Firefox's `distribution/`
    /// directory) and [`Self::register_firefox_bidi_auth_intercept`] /
    /// [`Self::handle_bidi_auth_event`] once the session connects.
    #[must_use]
    pub fn configure_firefox_browser_config(&self, mut config: BrowserConfig) -> BrowserConfig {
        config.session.bidi = true;
        config.browser.proxy.server = Some(format!("{PROXY_SCHEME}://{}", self.inner.addr));
        config
    }

    /// Builds the WebDriver `BiDi` `network.continueWithAuth` action supplying this proxy's
    /// ephemeral Basic credentials (`sb:<token>`).
    #[cfg(feature = "webdriver")]
    #[must_use]
    pub fn bidi_auth_action(&self) -> AuthAction {
        AuthAction::ProvideCredentials {
            credentials: AuthCredentials::basic(PROXY_USER, self.inner.token.expose()),
        }
    }

    /// Answers a single `BiDi` `network.authRequired` challenge (`request_id`) with this proxy's
    /// credentials via `network.continueWithAuth`.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if the `BiDi` session is unavailable or rejects the command.
    #[cfg(feature = "webdriver")]
    pub async fn answer_bidi_auth(
        &self,
        session: &BrowserSession,
        request_id: RequestId,
    ) -> Result<(), SeleniumBaseError> {
        session
            .bidi_continue_with_auth(request_id, self.bidi_auth_action())
            .await
    }

    /// Registers a `BiDi` `AuthRequired` network intercept and starts streaming `BiDi` network events
    /// for answering Firefox proxy `407` challenges via [`Self::handle_bidi_auth_event`].
    ///
    /// Keep the returned [`InterceptGuard`] alive for as long as Firefox needs proxy auth.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if `BiDi` is not connected or subscribing fails.
    #[cfg(feature = "webdriver")]
    pub async fn register_firefox_bidi_auth_intercept(
        &self,
        session: &BrowserSession,
    ) -> Result<
        (
            InterceptGuard,
            tokio::sync::mpsc::Receiver<BidiNetworkEvent>,
        ),
        SeleniumBaseError,
    > {
        let guard = session
            .bidi_add_intercept(vec![InterceptPhase::AuthRequired], None)
            .await?;
        let events = session.bidi_listen_network().await?;
        Ok((guard, events))
    }

    /// Answers `event` via `network.continueWithAuth` when it is [`BidiNetworkEvent::AuthRequired`].
    ///
    /// Returns `Ok(true)` if an authentication response was sent, or `Ok(false)` for other network
    /// events.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if sending `network.continueWithAuth` fails.
    #[cfg(feature = "webdriver")]
    pub async fn handle_bidi_auth_event(
        &self,
        session: &BrowserSession,
        event: &BidiNetworkEvent,
    ) -> Result<bool, SeleniumBaseError> {
        if matches!(event, BidiNetworkEvent::AuthRequired(_)) {
            self.answer_bidi_auth(session, event.request_id().clone())
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// The loopback address the proxy listens on; its IP is always `127.0.0.1`.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.addr
    }

    /// `http://sb:<token>@127.0.0.1:<port>`, for a launch or a client that sets its own proxy.
    /// It holds the token: pass it on, never print it.
    #[must_use]
    pub fn proxy_url(&self) -> Secret {
        self.inner.spec.clone()
    }

    /// The proxy for a browser context (`ContextOptions::proxy`). Its `Debug` hides the token.
    #[must_use]
    pub fn browser_proxy(&self) -> Proxy {
        self.inner.browser_proxy.clone()
    }

    /// The Chrome switches the proxy needs besides `--proxy-server`: the leaf pin (never the CA
    /// pin), [`PROXY_EVERYTHING_ARG`] and [`DISABLE_QUIC_ARG`].
    #[must_use]
    pub fn launch_args(&self) -> Vec<String> {
        chrome_args_for(&self.inner.shared.ca)
    }

    /// Points a Chrome launch at this proxy: the proxy with its token (answered over
    /// `Fetch.authRequired`, never put on the command line), [`MitmProxy::launch_args`], and
    /// [`MitmProxy::prime_url`] as the start page, so that the browser holds the proxy's
    /// credentials before any WebSocket.
    ///
    /// A start page already set on `options` is kept; an `http://` or `https://` one takes the
    /// credentials as well, as any page through the proxy does, but an `about:` or `data:` one does
    /// not. Call [`MitmProxy::prime_page`] on pages opened under a custom start URL or a secondary
    /// [`BrowserContext`](seleniumbase_rs::sb_cdp::BrowserContext) before opening a WebSocket. A
    /// start page set after this call, through [`LaunchOptions::into_builder`], replaces the priming
    /// page.
    ///
    /// # Errors
    ///
    /// Returns the error of making `options` again with the proxy: a browser that is attached to
    /// (a `cdp_url`) cannot be given a proxy.
    pub fn configure_launch(
        &self,
        options: LaunchOptions,
    ) -> Result<LaunchOptions, SeleniumBaseError> {
        let prime = options.url().is_none().then(|| self.prime_url());
        let mut builder = options.into_builder().proxy(self.inner.spec.expose());
        for arg in self.launch_args() {
            builder = builder.arg(arg);
        }
        if let Some(url) = prime {
            builder = builder.url(url);
        }
        builder.build()
    }

    /// Primes `page` with this proxy's credentials by navigating it to [`MitmProxy::prime_url`].
    ///
    /// [`MitmProxy::configure_launch`] sets the priming page automatically only when `options` has
    /// no start URL. Call this helper when using a custom start URL (`options.url().is_some()`,
    /// especially non-HTTP URLs such as `about:blank` or `data:`) or when creating pages in a
    /// secondary [`BrowserContext`](seleniumbase_rs::sb_cdp::BrowserContext), so Chrome holds the
    /// proxy's credentials before opening a `ws://` or `wss://` WebSocket.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if navigating `page` to [`MitmProxy::prime_url`] fails.
    pub async fn prime_page(&self, page: &Page) -> Result<(), SeleniumBaseError> {
        page.goto(self.prime_url()).await
    }

    /// The counts so far.
    #[must_use]
    pub fn stats(&self) -> MitmStats {
        self.inner.shared.counters.snapshot()
    }

    /// The egress requests leave through now, `None` for a direct connection.
    #[must_use]
    pub fn proxy_route(&self) -> Option<ProxyKey> {
        self.inner.shared.upstream.current().egress_key()
    }

    /// Sends the next requests through `egress` (or directly with `None`).
    ///
    /// The new upstream client is built first; on an error nothing changes. Requests under way
    /// finish through the old egress, the listener and the browser's connections stay, and
    /// [`SessionEvent::ProxyRotated`] is emitted.
    ///
    /// # Errors
    ///
    /// [`MitmError::Egress`] or [`MitmError::Upstream`] when the new client cannot be built.
    pub fn swap_proxy(&self, egress: Option<ProxyRoute>) -> Result<(), MitmError> {
        let shared = &self.inner.shared;
        let (from, to) = shared.upstream.swap_egress(egress, &shared.options)?;
        tracing::info!(?from, ?to, "MITM upstream egress swapped");
        shared.sink.emit(&SessionEvent::ProxyRotated { from, to });
        Ok(())
    }

    /// Sends the next requests with `profile`'s fingerprint, through the same egress.
    ///
    /// # Errors
    ///
    /// [`MitmError::Upstream`] when the new client cannot be built; nothing changes then.
    pub fn swap_wire_format(&self, profile: WireFormat) -> Result<(), MitmError> {
        let shared = &self.inner.shared;
        shared.upstream.swap_wire_format(profile, &shared.options)
    }

    /// Stops accepting, lets requests under way finish for up to `grace`, then aborts what is
    /// left. Every clone stops with it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn shutdown(self, grace: Duration) {
        self.inner.stop.send_replace(true);
        let task = locked(&self.inner.task).take();
        if let Some(task) = task {
            finish(task, grace).await;
        }
    }
}

/// The Chrome switches for a proxy whose leaves `ca` issues.
fn chrome_args_for(ca: &EphemeralCa) -> Vec<String> {
    vec![
        ca.spki_launch_arg(),
        PROXY_EVERYTHING_ARG.to_owned(),
        DISABLE_QUIC_ARG.to_owned(),
    ]
}

/// Waits up to `grace` for the accept loop, then aborts it, which drops and so aborts every
/// connection task it owns.
async fn finish(mut task: JoinHandle<()>, grace: Duration) {
    let ended = cleanup_within(grace, async {
        let _joined = (&mut task).await;
    })
    .await;
    if !ended {
        task.abort();
        let _aborted = task.await;
    }
}

/// A new proxy password: 128 random bits, hex encoded.
fn random_token() -> Result<Secret, MitmError> {
    random_hex().map(Secret::new)
}

/// 128 random bits, hex encoded.
fn random_hex() -> Result<String, MitmError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_unspecified| MitmError::Random)?;
    Ok(hex(&bytes))
}

/// Lower-case hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    const HIGH_NIBBLE_SHIFT: u8 = 4;
    const LOW_NIBBLE_MASK: u8 = 0x0f;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> HIGH_NIBBLE_SHIFT)]));
        text.push(char::from(DIGITS[usize::from(byte & LOW_NIBBLE_MASK)]));
    }
    text
}
