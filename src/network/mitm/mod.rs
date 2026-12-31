//! Loopback MITM forward proxy backed by `rama 0.6`.
//!
//! Runs over `TcpListener`, `HttpServer::auto`, `UpgradeLayer`, `PeekTlsClientHelloService`,
//! `TlsAcceptorLayer`, `HttpUpgradeMitmRelayLayer`, `rama::http::ws`, and optional
//! `rama::quic::proxy` + `Http3MitmRelay`.

mod auth;
pub(crate) mod destination;
mod firefox_policy;
mod options;
mod origin;
mod quic;
mod relay;
mod websocket;

#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use rama::extensions::Extension;
use rama::graceful::{Cause, Scope, WeakScope};
use rama::net::address::SocketAddress;
use rama::tcp::server::TcpListener;
use rama::tls::server::TlsServerConfig;
use seleniumbase_rs::sb_cdp::{LaunchOptions, Page, Proxy};
#[cfg(feature = "webdriver")]
use seleniumbase_rs::{
    AuthAction, AuthCredentials, BidiNetworkEvent, BrowserSession, InterceptGuard, InterceptPhase,
    RequestId,
};
use seleniumbase_rs::{BrowserConfig, SeleniumBaseError};
use thiserror::Error;
use tokio::sync::watch;

use self::auth::{ProxyToken, random_hex};
use self::relay::{build_upstream_state, spawn_tcp_listener};
use crate::domain::events::{EventSink, SessionEvent};
use crate::network::policy::QuicMitmPolicy;
use crate::network::proxy::{ProxyKey, ProxyRoute, Secret};
use crate::network::tls_server::{EphemeralCa, TlsServerError};
use crate::network::wire::{WireClient, WireFormat};
use crate::sync::locked;

pub use self::firefox_policy::{FirefoxMitmFiles, FirefoxMitmPolicy};
pub use self::options::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADERS, DEFAULT_MAX_WEBSOCKET_BYTES,
    DEFAULT_READ_TIMEOUT, DEFAULT_WEBSOCKET_IDLE_TIMEOUT, MAX_CONNECTIONS, MAX_HEADER_BYTES,
    MAX_HEADERS, MIN_HEADER_BYTES, MitmOptions,
};

/// Username for browser proxy Basic auth; the proxy's random 128-bit token is the password.
pub const PROXY_USER: &str = "sb";
/// Reserved `.invalid` (RFC 6761) host serving the proxy's credential-priming page.
pub const PRIME_HOST: &str = "sb-mitm.invalid";
/// Chrome switch removing the implicit loopback bypass so loopback targets traverse the proxy.
pub const PROXY_EVERYTHING_ARG: &str = "--proxy-bypass-list=<-loopback>";
/// Chrome switch disabling QUIC when UDP/HTTP/3 MITM interception is inactive.
pub const DISABLE_QUIC_ARG: &str = "--disable-quic";

const PROXY_SCHEME: &str = "http";

/// Errors returned while starting, mutating, or rejecting traffic in [`MitmProxy`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MitmError {
    /// Failed to bind the loopback TCP or UDP listener.
    #[error("failed to bind loopback proxy listener: {0}")]
    Bind(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Failed to generate or configure the ephemeral CA or TLS context.
    #[error("TLS error: {0}")]
    Tls(#[from] TlsServerError),
    /// Caller-supplied [`MitmOptions`] violated a limit or invariant.
    #[error("invalid MITM options: {0}")]
    InvalidOptions(&'static str),
    /// Failed to build the upstream impersonating client.
    #[error("upstream client error: {0}")]
    Upstream(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// System CSPRNG failed while generating the auth token or priming path.
    #[error("system CSPRNG failed")]
    Random,
    /// `CONNECT` or absolute-form request target was malformed.
    #[error("bad proxy target: {0}")]
    BadTarget(&'static str),
    /// Request `Host` header did not match the tunnel origin.
    #[error("Host header does not match CONNECT origin")]
    HostMismatch,
    /// Request or response body exceeded [`MitmOptions::max_body_bytes`].
    #[error("body exceeded limit of {limit} bytes")]
    BodyTooLarge {
        /// Configured maximum body bytes.
        limit: usize,
    },
    /// Browser `User-Agent` major version differed from the measured wire profile.
    #[error("browser major {browser} does not match measured profile {measured}")]
    VersionMismatch {
        /// Major version reported by the browser.
        browser: u32,
        /// Major version of the active wire profile.
        measured: u32,
    },
    /// Upgrade request violated RFC 6455 opening handshake rules.
    #[error("malformed upgrade request: {0}")]
    MalformedUpgrade(&'static str),
    /// Target or upgrade protocol is refused rather than tunnelled blind.
    #[error("not intercepted: {0}")]
    NotIntercepted(&'static str),
}

impl MitmError {
    pub(crate) fn bind<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self::Bind(err.into())
    }

    pub(crate) fn upstream<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self::Upstream(err.into())
    }
}

/// Snapshot of MITM proxy traffic counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MitmStats {
    /// Total browser connections accepted.
    pub connections: u64,
    /// Total intercepted TLS, WebSocket, or QUIC tunnels opened.
    pub tunnels: u64,
    /// Requests rejected with `407 Proxy Authentication Required`.
    pub unauthorized: u64,
    /// Requests or tunnels refused by destination, protocol, or header policy.
    pub refused: u64,
    /// Requests and WebSocket handshakes answered by an upstream.
    pub forwarded: u64,
    /// Upstream request or handshake failures returned as `502`.
    pub upstream_errors: u64,
    /// Switched WebSocket relays accepted.
    pub websockets: u64,
    /// Requests answered directly by the proxy's priming page.
    pub primed: u64,
}

#[derive(Debug, Default)]
pub(super) struct Counters {
    pub(super) connections: AtomicU64,
    pub(super) tunnels: AtomicU64,
    pub(super) unauthorized: AtomicU64,
    pub(super) refused: AtomicU64,
    pub(super) forwarded: AtomicU64,
    pub(super) upstream_errors: AtomicU64,
    pub(super) websockets: AtomicU64,
    pub(super) primed: AtomicU64,
}

impl Counters {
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

#[derive(Debug)]
pub(super) struct UpstreamState {
    pub(super) profile: WireFormat,
    pub(super) egress: Option<ProxyRoute>,
    pub(super) client: WireClient,
    pub(super) websocket_client: Option<WireClient>,
}

impl UpstreamState {
    pub(super) fn egress_key(&self) -> Option<ProxyKey> {
        self.egress.as_ref().map(|route| route.key().clone())
    }
}

#[derive(Clone)]
pub(super) struct MitmState {
    pub(super) mitm_tls: TlsServerConfig,
    pub(super) token: Arc<ProxyToken>,
    pub(super) upstream: Arc<ArcSwap<UpstreamState>>,
    pub(super) counters: Arc<Counters>,
    pub(super) options: MitmOptions,
    pub(super) sink: Arc<dyn EventSink>,
    pub(super) prime_path: Arc<str>,
    pub(super) stop: watch::Receiver<bool>,
    pub(super) scope: WeakScope,
}

impl Extension for MitmState {}

impl std::fmt::Debug for MitmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmState")
            .field("token", &self.token)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

struct Inner {
    addr: SocketAddr,
    quic_addr: Option<SocketAddr>,
    ca: Arc<EphemeralCa>,
    token: Arc<ProxyToken>,
    spec: Secret,
    browser_proxy: Proxy,
    prime_path: Arc<str>,
    upstream: Arc<ArcSwap<UpstreamState>>,
    counters: Arc<Counters>,
    options: MitmOptions,
    sink: Arc<dyn EventSink>,
    stop: watch::Sender<bool>,
    scope: Mutex<Option<Scope>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        if let Some(scope) = locked(&self.scope).take() {
            scope.abort(Cause::Reason("MITM proxy dropped"));
        }
    }
}

/// Loopback MITM forward proxy backed by `rama 0.6`.
///
/// Clones share one listener, upstream slot, and lifecycle handle. Call [`Self::shutdown`] to
/// drain cleanly, or drop the last clone to abort remaining tasks.
#[doc(alias = "TlsSpoofingProxy")]
#[derive(Clone)]
pub struct MitmProxy {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for MitmProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let upstream = self.inner.upstream.load();
        f.debug_struct("MitmProxy")
            .field("addr", &self.inner.addr)
            .field("quic_addr", &self.inner.quic_addr)
            .field("profile", &upstream.profile.source())
            .field("egress", &upstream.egress_key())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl MitmProxy {
    /// Binds `127.0.0.1:0` and starts serving HTTP/1.1, HTTP/2, WebSocket, and optional
    /// QUIC/HTTP/3 MITM interception.
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::InvalidOptions`] when `options` violate bounds, [`MitmError::Tls`]
    /// when the ephemeral CA or TLS context fails, [`MitmError::Upstream`] when the upstream
    /// client fails, [`MitmError::Bind`] when loopback binding fails, or [`MitmError::Random`]
    /// when the system CSPRNG fails.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn start(
        profile: WireFormat,
        egress: Option<ProxyRoute>,
        options: MitmOptions,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self, MitmError> {
        options.validate()?;
        let ca = match &options.ca {
            Some(existing) => Arc::clone(existing),
            None => Arc::new(EphemeralCa::generate()?),
        };
        let mitm_tls = ca.rama_tls_server_config()?;
        let token = Arc::new(ProxyToken::generate(PROXY_USER)?);
        let prime_path: Arc<str> = format!("/{}", random_hex()?).into();
        let upstream_state = build_upstream_state(profile, egress, &options)?;
        let egress_tls = upstream_state.client.tls_client_config();
        let upstream = Arc::new(ArcSwap::from_pointee(upstream_state));
        let counters = Arc::new(Counters::default());

        let scope = Scope::new();
        let weak_scope = scope.clone_weak();
        let (stop, stop_rx) = watch::channel(false);

        let tcp_listener = TcpListener::build(weak_scope.clone())
            .bind_address(SocketAddress::from(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                0,
            ))))
            .await
            .map_err(MitmError::bind)?;
        let addr = tcp_listener.local_addr().map_err(MitmError::bind)?;

        let quic_addr = start_optional_quic(
            &scope,
            weak_scope.clone(),
            &ca,
            egress_tls,
            &options,
            Arc::clone(&counters),
        )
        .await?;

        let spec = Secret::new(format!(
            "{PROXY_SCHEME}://{PROXY_USER}:{}@{addr}",
            token.password_secret().expose()
        ));
        let browser_proxy = Proxy::parse(spec.expose())
            .map_err(|_err| MitmError::InvalidOptions("the proxy address does not parse"))?;

        let state = MitmState {
            mitm_tls,
            token: Arc::clone(&token),
            upstream: Arc::clone(&upstream),
            counters: Arc::clone(&counters),
            options: options.clone(),
            sink: Arc::clone(&sink),
            prime_path: Arc::clone(&prime_path),
            stop: stop_rx,
            scope: weak_scope.clone(),
        };

        spawn_tcp_listener(&scope, weak_scope, tcp_listener, state);
        tracing::debug!(%addr, ?quic_addr, "MITM proxy listening");

        Ok(Self {
            inner: Arc::new(Inner {
                addr,
                quic_addr,
                ca,
                token,
                spec,
                browser_proxy,
                prime_path,
                upstream,
                counters,
                options,
                sink,
                stop,
                scope: Mutex::new(Some(scope)),
            }),
        })
    }

    /// Loopback TCP socket address the proxy listens on.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.inner.addr
    }

    /// Alias for [`Self::addr`].
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.addr
    }

    /// Loopback TCP port the proxy listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.inner.addr.port()
    }

    /// Bound loopback UDP address when QUIC/HTTP/3 MITM interception is active.
    #[must_use]
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.inner.quic_addr
    }

    /// Whether the QUIC/HTTP/3 MITM listener is active (`--disable-quic` omitted).
    #[must_use]
    pub fn is_quic_active(&self) -> bool {
        self.inner.quic_addr.is_some()
    }

    /// Ephemeral CA backing leaf certificate issuance.
    #[must_use]
    pub fn ca(&self) -> &EphemeralCa {
        &self.inner.ca
    }

    /// Proxy credentials `(username, password)` for CDP `Fetch.authRequired`.
    #[must_use]
    pub fn credentials(&self) -> (&str, &str) {
        self.inner.token.credentials()
    }

    /// `http://sb:<token>@127.0.0.1:<port>` for CDP launch or browser-context proxy wiring.
    #[must_use]
    pub fn proxy_url(&self) -> Secret {
        self.inner.spec.clone()
    }

    /// Parsed CDP [`Proxy`] handle whose `Debug` output hides the token.
    #[must_use]
    pub fn browser_proxy(&self) -> Proxy {
        self.inner.browser_proxy.clone()
    }

    /// Active egress route key, or `None` for direct egress.
    #[must_use]
    pub fn proxy_route(&self) -> Option<ProxyKey> {
        self.inner.upstream.load().egress_key()
    }

    /// URL of the proxy's internal credential-priming page on [`PRIME_HOST`].
    #[must_use]
    pub fn prime_url(&self) -> String {
        format!("https://{PRIME_HOST}{}", self.inner.prime_path)
    }

    /// Navigates `page` to [`Self::prime_url`] so Chrome caches the proxy token before any WebSocket.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if navigation fails.
    pub async fn prime_page(&self, page: &Page) -> Result<(), SeleniumBaseError> {
        page.goto(self.prime_url()).await
    }

    /// Chrome switches required besides `--proxy-server`: SPKI pin, loopback bypass removal, and
    /// `--disable-quic` when QUIC MITM is inactive.
    #[must_use]
    pub fn launch_args(&self) -> Vec<String> {
        chrome_args_for(&self.inner.ca, self.is_quic_active())
    }

    /// Configures Chromium [`LaunchOptions`] to route through this proxy with its switches and
    /// priming start URL (preserving any caller-supplied start URL).
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if `options` cannot be rebuilt with proxy flags.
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

    /// Builds a Mozilla Enterprise [`FirefoxMitmPolicy`] trusting this proxy's ephemeral CA.
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::Tls`] if PEM export fails.
    pub fn firefox_mitm_policy(&self) -> Result<FirefoxMitmPolicy, MitmError> {
        Ok(FirefoxMitmPolicy::from_ca(&self.inner.ca)?)
    }

    /// Configures a Firefox [`BrowserConfig`] to route through this proxy over WebDriver `BiDi`
    /// without embedding credentials in the proxy URL.
    #[must_use]
    pub fn configure_firefox_browser_config(&self, mut config: BrowserConfig) -> BrowserConfig {
        config.session.bidi = true;
        config.browser.proxy.server = Some(format!("{PROXY_SCHEME}://{}", self.inner.addr));
        config
    }

    /// Builds the WebDriver `BiDi` `network.continueWithAuth` action carrying this proxy's token.
    #[cfg(feature = "webdriver")]
    #[must_use]
    pub fn bidi_auth_action(&self) -> AuthAction {
        let (user, pass) = self.credentials();
        AuthAction::ProvideCredentials {
            credentials: AuthCredentials::basic(user, pass),
        }
    }

    /// Answers a single `BiDi` `network.authRequired` challenge (`request_id`).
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

    /// Registers a `BiDi` `AuthRequired` intercept and streams network events for Firefox proxy auth.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if `BiDi` is disconnected or intercept registration fails.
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
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if `network.continueWithAuth` fails.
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

    /// Atomically swaps the upstream egress proxy without dropping browser connections and emits
    /// [`SessionEvent::ProxyRotated`].
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::Upstream`] if the replacement client cannot be built.
    pub fn swap_proxy(&self, egress: Option<ProxyRoute>) -> Result<(), MitmError> {
        let current = self.inner.upstream.load();
        let from = current.egress_key();
        let to = egress.as_ref().map(|route| route.key().clone());
        let next = build_upstream_state(current.profile.clone(), egress, &self.inner.options)?;
        self.inner.upstream.store(Arc::new(next));
        tracing::info!(?from, ?to, "MITM upstream egress swapped");
        self.inner
            .sink
            .emit(&SessionEvent::ProxyRotated { from, to });
        Ok(())
    }

    /// Atomically swaps the upstream wire profile without dropping browser connections.
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::Upstream`] if the replacement client cannot be built.
    pub fn swap_wire_format(&self, profile: WireFormat) -> Result<(), MitmError> {
        let current = self.inner.upstream.load();
        let next = build_upstream_state(profile, current.egress.clone(), &self.inner.options)?;
        self.inner.upstream.store(Arc::new(next));
        Ok(())
    }

    /// Returns a snapshot of traffic counters.
    #[must_use]
    pub fn stats(&self) -> MitmStats {
        self.inner.counters.snapshot()
    }

    /// Stops accepting new connections, drains in-flight work up to `grace`, then aborts the rest.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn shutdown(self, grace: Duration) {
        self.inner.stop.send_replace(true);
        let scope = locked(&self.inner.scope).take();
        if let Some(scope) = scope {
            let scope = scope.with_grace(grace);
            scope.cancel(Cause::Reason("MITM proxy shutdown"));
            if let Err(err) = scope.join().await {
                tracing::debug!(%err, "MITM proxy scope aborted after grace");
            }
        }
    }
}

fn chrome_args_for(ca: &EphemeralCa, quic_active: bool) -> Vec<String> {
    let mut args = vec![ca.spki_launch_arg(), PROXY_EVERYTHING_ARG.to_owned()];
    if !quic_active {
        args.push(DISABLE_QUIC_ARG.to_owned());
    }
    args
}

async fn start_optional_quic(
    scope: &Scope,
    weak_scope: WeakScope,
    ca: &EphemeralCa,
    egress_tls: rama::tls::client::TlsClientConfig,
    options: &MitmOptions,
    counters: Arc<Counters>,
) -> Result<Option<SocketAddr>, MitmError> {
    match options.quic_mitm {
        QuicMitmPolicy::Disabled => Ok(None),
        QuicMitmPolicy::Auto => {
            match quic::spawn_quic_mitm(scope, weak_scope, ca, egress_tls, options, counters).await
            {
                Ok(addr) => Ok(Some(addr)),
                Err(err) => {
                    tracing::warn!(%err, "QUIC MITM failed to start under Auto; falling back to TCP");
                    Ok(None)
                }
            }
        }
        QuicMitmPolicy::Required => {
            quic::spawn_quic_mitm(scope, weak_scope, ca, egress_tls, options, counters)
                .await
                .map(Some)
        }
    }
}
