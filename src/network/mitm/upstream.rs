//! The upstream client behind the proxy, replaced whole when the egress or the profile changes.
//!
//! It is the impersonating client of `wire::client` with what a proxy needs on top: no
//! redirects (the browser follows them), no decompression (`Content-Encoding` passes through),
//! no default headers (the browser's own go out), verification always on, and bounded connect
//! and read phases. Beside it, a second client sends the measured WebSocket `ClientHello`
//! (HTTP/1.1 only) for WebSocket handshakes, with the same egress, resolver, roots and timeouts.
//! Of the proxy's files, only this one names wreq types.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use btls::ssl::{SslConnector, SslMethod, SslVerifyMode};
use btls::x509::X509;
#[cfg(feature = "http3")]
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Version};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio_btls::SslStream;
use wreq::dns::{Name, Resolve};
use wreq::header::OrigHeaderMap;
use wreq::tls::trust::CertStore;

use super::body::{Capped, ProxyBody, RelayIo};
use super::destination::{self, PublicOnly};
#[cfg(feature = "http3")]
use super::upstream_http3::{
    Http3AttemptError, Http3Upstream, build_http3_upstream, collect_capped_body, now_secs,
    record_mitm_alt_svc, send_http3_attempt,
};
use super::{MitmError, MitmOptions};
use crate::network::capture::h2::site::ALPN_H2;
use crate::network::convert;
#[cfg(feature = "http3")]
use crate::network::http3::{Http3Mode, alt_svc::Http3Target};
use crate::network::proxy::route::{ProxyKey, ProxyRoute};
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::header_spec::RequestShape;
use crate::network::spec::measurement;
use crate::network::spec::tls_spec::TlsSpec;
use crate::network::wire::{PRIORITY_HEADER, SEC_FETCH_DEST, WireFormat, WireFormatError};
use crate::sync::{locked, read_locked, write_locked};

/// How `Host` is spelled on HTTP/1.1, where the client writes it first.
const HOST_SPELLING: &str = "Host";
/// Header values `Debug` must never print.
const SENSITIVE: [&str; 2] = ["cookie", "authorization"];
/// How many origins are remembered in the protocol cache before it starts over.
const MITM_MAX_REMEMBERED_ORIGINS: usize = 1024;
/// ALPN protocol-list wire bytes offering HTTP/2 then HTTP/1.1 for unseen HTTPS origins.
const PROBE_ALPN_OFFER: &[u8] = b"\x02h2\x08http/1.1";
/// How Chrome spells the fields of a WebSocket handshake that the measured lists may not hold
/// (Chromium's `websocket_handshake_constants`).
const WEBSOCKET_SPELLING: [&str; 9] = [
    "Connection",
    "Upgrade",
    "Pragma",
    "Cache-Control",
    "Origin",
    "Sec-WebSocket-Version",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Extensions",
    "Sec-WebSocket-Protocol",
];

/// The connection a request leaves on, which decides the spelling and the extra headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leg {
    /// HTTP/2: lower-case names and the measured `priority`.
    Http2,
    /// HTTP/1.1: `Host` first and the measured spelling.
    Http1,
    /// A WebSocket handshake: HTTP/1.1, with Chrome's spelling of the handshake fields.
    WebSocket,
}

/// What the upstream did with a WebSocket handshake.
pub(super) enum Handshake {
    /// It answered `101`: its headers, and the switched connection.
    Switched {
        /// The headers of the `101`.
        headers: HeaderMap,
        /// The connection, switched.
        stream: Box<dyn RelayIo>,
    },
    /// It answered anything else, which goes to the browser as an ordinary answer.
    Answered(Response<ProxyBody>),
}

/// One request as it leaves the proxy, before the wire spelling is applied.
pub(super) struct Outbound {
    pub(super) method: Method,
    /// The full URL.
    pub(super) url: String,
    /// `scheme://host:port`, for the protocol memory.
    pub(super) origin: String,
    /// The browser's headers in its order, hop-by-hop fields removed.
    pub(super) headers: Vec<(HeaderName, HeaderValue)>,
    /// The body, unless the browser sent none.
    pub(super) body: Option<Capped<Incoming>>,
}

/// The client requests leave through, with the profile and egress it was built from.
pub(super) struct Upstream {
    /// The impersonating client.
    client: wreq::Client,
    /// The client of WebSocket handshakes, `None` when no WebSocket hello is measured for the
    /// profile's browser.
    websocket: Option<wreq::Client>,
    /// Optional HTTP/3 upstream leg (`sbrs-h3d` pool + `Alt-Svc` cache).
    #[cfg(feature = "http3")]
    http3: Option<Http3Upstream>,
    /// The profile whose TLS, HTTP/2 and spelling the client sends.
    profile: WireFormat,
    /// The egress, `None` for a direct connection.
    egress: Option<ProxyRoute>,
    /// Measured spelling of header names, for HTTP/1.1 upstreams.
    spelling: HashMap<HeaderName, String>,
    /// Negotiated wire leg remembered per origin so neither `priority` nor casing leaks.
    origin_legs: Mutex<HashMap<String, Leg>>,
    /// DER roots for upstream verification (empty means web roots).
    roots: Vec<Vec<u8>>,
    /// Host overrides for ALPN probing before the first request.
    resolve: Vec<(String, SocketAddr)>,
    /// Whether loopback/private addresses may be probed directly.
    allow_private_destinations: bool,
    /// Connect/TLS handshake timeout for ALPN probing.
    connect_timeout: Duration,
}

impl fmt::Debug for Upstream {
    /// The profile source and the egress key; never a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("profile", &self.profile.source())
            .field("egress", &self.egress_key())
            .finish_non_exhaustive()
    }
}

impl Upstream {
    /// Builds the client for `profile` through `egress`.
    pub(super) fn build(
        profile: WireFormat,
        egress: Option<ProxyRoute>,
        options: &MitmOptions,
    ) -> Result<Self, MitmError> {
        let client = client(&profile, egress.as_ref(), options)?;
        let websocket = websocket_spec(&profile)
            .map(|spec| websocket_client(&spec, egress.as_ref(), options))
            .transpose()?;
        let spelling = spelling_of(&profile);
        #[cfg(feature = "http3")]
        let http3 = build_http3_upstream(&profile, egress.as_ref(), options)?;
        Ok(Self {
            client,
            websocket,
            #[cfg(feature = "http3")]
            http3,
            profile,
            egress,
            spelling,
            origin_legs: Mutex::default(),
            roots: options.upstream_roots.clone(),
            resolve: options.resolve.clone(),
            allow_private_destinations: options.allow_private_destinations,
            connect_timeout: options.connect_timeout,
        })
    }

    /// Where the active client profile was measured from.
    pub(super) fn profile_source(&self) -> &str {
        self.profile.source()
    }

    /// The Chrome major the profile was measured as.
    pub(super) fn major(&self) -> u32 {
        self.profile.major()
    }

    /// The egress key, `None` for a direct connection.
    pub(super) fn egress_key(&self) -> Option<ProxyKey> {
        self.egress.as_ref().map(|route| route.key().clone())
    }

    /// Whether WebSocket handshakes can leave with a measured hello.
    pub(super) fn speaks_websocket(&self) -> bool {
        self.websocket.is_some()
    }

    /// Sends a WebSocket handshake over HTTP/1.1 with the measured WebSocket hello. A `101`
    /// comes back switched; any other answer with its body capped at `max_body`. The error names
    /// what failed in words, as [`Upstream::send`] does.
    pub(super) async fn open_websocket(
        &self,
        url: String,
        headers: Vec<(HeaderName, HeaderValue)>,
        max_body: usize,
    ) -> Result<Handshake, &'static str> {
        let client = self
            .websocket
            .as_ref()
            .ok_or("no WebSocket ClientHello is measured for this profile")?;
        let (headers, order) = self.wire_headers(headers, Leg::WebSocket);
        let response = client
            .get(url)
            .version(Version::HTTP_11)
            .default_headers(false)
            .headers(headers)
            .orig_headers(order)
            .send()
            .await
            .map_err(|error| failure_kind(&error))?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            let response: Response<wreq::Body> = response.into();
            return Ok(Handshake::Answered(
                response.map(|body| Capped::new(body, max_body).boxed_unsync()),
            ));
        }
        let headers = response.headers().clone();
        let stream = response
            .upgrade()
            .await
            .map_err(|_error| "the upstream connection was not handed over after its 101")?;
        Ok(Handshake::Switched {
            headers,
            stream: Box::new(stream),
        })
    }

    /// Sends one request and returns the answer with its body capped at `max_body`. The error
    /// names what failed in words; the client's own error text, which can hold the URL, is
    /// never kept.
    pub(super) async fn send(
        &self,
        mut outbound: Outbound,
        max_body: usize,
    ) -> Result<Response<ProxyBody>, &'static str> {
        #[cfg(feature = "http3")]
        let mut buffered_body: Option<Bytes> = None;

        #[cfg(feature = "http3")]
        if let Some(h3) = &self.http3
            && outbound.url.starts_with("https://")
            && let Http3Target::Use { alt_port } =
                h3.alt_svc
                    .target_port(h3.mode, &outbound.origin, now_secs())
        {
            if h3.tcp_only_proxy {
                if h3.mode == Http3Mode::StrictHttp3 {
                    return Err("the egress proxy is TCP-only and cannot carry HTTP/3");
                }
            } else if let Ok(parsed_url) = url::Url::parse(&outbound.url) {
                if let Some(capped) = outbound.body.take() {
                    buffered_body = Some(collect_capped_body(capped).await?);
                }
                match send_http3_attempt(
                    h3,
                    &outbound.method,
                    &parsed_url,
                    &outbound.headers,
                    buffered_body.as_deref(),
                    alt_port,
                    max_body,
                )
                .await
                {
                    Ok(response) => {
                        record_mitm_alt_svc(h3, &outbound.origin, &parsed_url, response.headers());
                        return Ok(response);
                    }
                    Err(Http3AttemptError::Fatal(reason)) => return Err(reason),
                    Err(Http3AttemptError::Transport(reason)) => {
                        if h3.mode == Http3Mode::StrictHttp3 {
                            return Err(reason);
                        }
                        tracing::debug!(
                            reason,
                            "MITM HTTP/3 upstream failed; cooling down origin and falling back to HTTP/2"
                        );
                        h3.alt_svc
                            .record_failure(&outbound.origin, now_secs(), h3.cooldown);
                    }
                }
            }
        }

        let leg = self.resolve_leg(&outbound.origin, &outbound.url).await;
        let (headers, order) = self.wire_headers(outbound.headers, leg);
        let mut request = self
            .client
            .request(outbound.method, &outbound.url)
            .default_headers(false)
            .headers(headers)
            .orig_headers(order);
        #[cfg(feature = "http3")]
        if let Some(bytes) = buffered_body {
            request = request.body(wreq::Body::from(bytes));
        } else if let Some(body) = outbound.body {
            request = request.body(wreq::Body::wrap(body));
        }
        #[cfg(not(feature = "http3"))]
        if let Some(body) = outbound.body {
            request = request.body(wreq::Body::wrap(body));
        }
        let response = request.send().await.map_err(|error| failure_kind(&error))?;
        self.remember(outbound.origin.clone(), response.version());
        #[cfg(feature = "http3")]
        if let Some(h3) = &self.http3
            && outbound.url.starts_with("https://")
            && let Ok(parsed_url) = url::Url::parse(&outbound.url)
        {
            record_mitm_alt_svc(h3, &outbound.origin, &parsed_url, response.headers());
        }
        let response: Response<wreq::Body> = response.into();
        Ok(response.map(|body| Capped::new(body, max_body).boxed_unsync()))
    }

    /// The headers and their wire order: the browser's list with the measured spelling,
    /// `Host` first on HTTP/1.1 (the client fills it in), on HTTP/2 the measured `priority` for
    /// the request's destination at the end, as Chrome sends it, and on a WebSocket handshake
    /// Chrome's spelling of the handshake fields the measured lists do not hold.
    fn wire_headers(
        &self,
        list: Vec<(HeaderName, HeaderValue)>,
        leg: Leg,
    ) -> (HeaderMap, OrigHeaderMap) {
        let mut map = HeaderMap::with_capacity(list.len() + 1);
        let mut order = OrigHeaderMap::with_capacity(list.len() + 2);
        if leg != Leg::Http2 {
            order.insert(HOST_SPELLING);
        }
        let priority = if leg == Leg::Http2 {
            self.priority_for(&list)
        } else {
            None
        };
        for (name, mut value) in list {
            if SENSITIVE.contains(&name.as_str()) {
                value.set_sensitive(true);
            }
            let spelled = match self.spelling.get(&name) {
                Some(measured) => measured.clone(),
                None if leg == Leg::WebSocket => websocket_spelling(&name)
                    .map_or_else(|| name.as_str().to_owned(), str::to_owned),
                None => name.as_str().to_owned(),
            };
            order.insert(spelled);
            map.append(name, value);
        }
        if let Some(value) = priority {
            order.insert(PRIORITY_HEADER);
            map.append(HeaderName::from_static(PRIORITY_HEADER), value);
        }
        (map, order)
    }

    /// The measured `priority` for the request's `Sec-Fetch-Dest`, unless it has one already.
    fn priority_for(&self, list: &[(HeaderName, HeaderValue)]) -> Option<HeaderValue> {
        if list
            .iter()
            .any(|(name, _)| name.as_str() == PRIORITY_HEADER)
        {
            return None;
        }
        let (_, dest) = list
            .iter()
            .find(|(name, _)| name.as_str() == SEC_FETCH_DEST)?;
        let measured = self
            .profile
            .header_spec()
            .priority_for(dest.to_str().ok()?)?;
        HeaderValue::from_str(measured).ok()
    }

    /// Determines the wire leg for `origin` before preparing headers so unseen HTTP/1.1 origins
    /// never receive an HTTP/2 `priority` header on their first request.
    async fn resolve_leg(&self, origin: &str, url: &str) -> Leg {
        if !url.starts_with("https://") {
            return Leg::Http1;
        }
        if let Some(leg) = locked(&self.origin_legs).get(origin).copied() {
            return leg;
        }
        if self.egress.is_some() {
            // Avoid opening an extra tunnel through the egress proxy; `remember` promotes HTTP/2
            // origins once their first response arrives.
            return Leg::Http1;
        }
        let Some(leg) = self.probe_https_alpn(origin).await else {
            return Leg::Http1;
        };
        self.cache_leg(origin.to_owned(), leg);
        leg
    }

    /// Probes an unseen direct HTTPS origin's TLS ALPN to learn `h2` vs `http/1.1` before
    /// serializing headers for the first request.
    async fn probe_https_alpn(&self, origin: &str) -> Option<Leg> {
        let (host, port) = parse_https_origin(origin)?;
        if !self.allow_private_destinations && destination::refused_host(host).is_some() {
            return None;
        }
        let addr = self.resolve_probe_addr(host, port).await?;
        let mut builder = SslConnector::builder(SslMethod::tls()).ok()?;
        builder.set_alpn_protos(PROBE_ALPN_OFFER).ok()?;
        builder.set_verify(SslVerifyMode::PEER);
        for der in &self.roots {
            let cert = X509::from_der(der).ok()?;
            builder.cert_store_mut().add_cert(cert).ok()?;
        }
        let mut config = builder.build().configure().ok()?;
        if host.parse::<IpAddr>().is_ok() {
            config.set_use_server_name_indication(false);
        }
        let ssl = config.into_ssl(host).ok()?;
        tokio::time::timeout(self.connect_timeout, async move {
            let tcp = TcpStream::connect(addr).await.ok()?;
            let mut tls = SslStream::new(ssl, tcp).ok()?;
            Pin::new(&mut tls).connect().await.ok()?;
            let leg = if tls.ssl().selected_alpn_protocol() == Some(ALPN_H2) {
                Leg::Http2
            } else {
                Leg::Http1
            };
            let _closed = tls.shutdown().await;
            Some(leg)
        })
        .await
        .ok()
        .flatten()
    }

    /// Resolves `(host, port)` under the same destination rules as the main `wreq` client.
    async fn resolve_probe_addr(&self, host: &str, port: u16) -> Option<SocketAddr> {
        if !self.allow_private_destinations {
            let mut addrs = match PublicOnly::system(&self.resolve)
                .resolve(Name::from(host))
                .await
            {
                Ok(addrs) => addrs,
                Err(error) => {
                    tracing::debug!(%error, "ALPN probe skipped private or unresolvable host");
                    return None;
                }
            };
            let addr = addrs.next()?;
            return Some(SocketAddr::new(addr.ip(), port));
        }
        if let Some((_, fixed)) = self.resolve.iter().find(|(name, _)| name == host) {
            return Some(SocketAddr::new(fixed.ip(), port));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, port));
        }
        let mut addrs = tokio::net::lookup_host((host, port)).await.ok()?;
        addrs.next()
    }

    /// Stores the negotiated `leg` for `origin`, bounded by `MITM_MAX_REMEMBERED_ORIGINS`.
    fn cache_leg(&self, origin: String, leg: Leg) {
        let mut origins = locked(&self.origin_legs);
        if origins.len() >= MITM_MAX_REMEMBERED_ORIGINS && !origins.contains_key(&origin) {
            origins.clear();
        }
        origins.insert(origin, leg);
    }

    /// Remembers the protocol version `origin` actually answered over.
    fn remember(&self, origin: String, version: Version) {
        let leg = if version == Version::HTTP_11 || version == Version::HTTP_10 {
            Leg::Http1
        } else {
            Leg::Http2
        };
        self.cache_leg(origin, leg);
    }
}

/// The impersonating client for a proxy.
fn client(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<wreq::Client, MitmError> {
    finish(profile.client_builder()?, egress, options)
}

/// The measured WebSocket hello of the profile's browser and system, without the known gaps,
/// when one is measured for the profile's major version.
pub(super) fn websocket_spec(profile: &WireFormat) -> Option<TlsSpec> {
    let entry = match measurement::get(profile.kind(), profile.os()) {
        Ok(entry) => entry,
        Err(error) => {
            tracing::debug!(%error, "no measured websocket spec for profile");
            return None;
        }
    };
    if entry.major != profile.major() {
        return None;
    }
    let spec = entry.tls_websocket.as_ref()?;
    Some(spec.without_known_gaps(&entry.provenance.known_gaps))
}

/// The client of WebSocket handshakes: the measured WebSocket hello, HTTP/1.1 only, and the
/// same proxy settings as [`client`].
fn websocket_client(
    spec: &TlsSpec,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<wreq::Client, MitmError> {
    let tls = convert::tls_options(spec).map_err(WireFormatError::from)?;
    let builder = wreq::Client::builder()
        .tls_options(tls)
        .tls_sni(spec.has_extension(ext_id::SERVER_NAME))
        .http1_only();
    finish(builder, egress, options)
}

/// Adds what a proxy needs to a started client and builds it: no redirects, no decompression,
/// bounded phases, the egress or none, the upstream roots, and the destination filter.
fn finish(
    builder: wreq::ClientBuilder,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<wreq::Client, MitmError> {
    let mut builder = builder
        .redirect(wreq::redirect::Policy::none())
        .referer(false)
        .gzip(false)
        .brotli(false)
        .deflate(false)
        .zstd(false)
        .connect_timeout(options.connect_timeout)
        .read_timeout(options.read_timeout)
        .pool_idle_timeout(options.idle_timeout);
    builder = match egress {
        Some(egress) => builder.proxy(egress_proxy(egress)?),
        None => builder.no_proxy(),
    };
    // Without an egress this proxy is the one that resolves names and connects, so it is the
    // one that must keep a page away from the machine and its network. Through an egress the
    // names are resolved on the other side.
    let guarded = egress.is_none() && !options.allow_private_destinations;
    if !options.upstream_roots.is_empty() {
        let roots = options.upstream_roots.iter().map(Vec::as_slice);
        let store = CertStore::from_der_certs(roots).map_err(|_error| {
            MitmError::InvalidOptions("an upstream root is not a DER certificate")
        })?;
        builder = builder.tls_cert_store(store);
    }
    if guarded {
        // The fixed answers go through the resolver too, so they get the same check.
        builder = builder.dns_resolver(PublicOnly::system(&options.resolve));
    } else {
        for (host, addr) in &options.resolve {
            builder = builder.resolve(host.clone(), *addr);
        }
    }
    builder.build().map_err(|_error| {
        MitmError::Upstream(WireFormatError::Build(
            "the client refused the proxy settings".to_owned(),
        ))
    })
}

/// The egress as a client proxy, credentials attached; they never leave this function.
///
/// The credentials of an HTTP or HTTPS proxy travel in a sensitive `Proxy-Authorization` header
/// and never in the proxy address, which the client prints in its trace logs. A SOCKS proxy
/// takes them in the address, because its handshake has no header; that address is never logged
/// by this crate.
pub(super) fn egress_proxy(egress: &ProxyRoute) -> Result<wreq::Proxy, MitmError> {
    let (scheme, host, port, credentials) = egress.client_proxy_parts();
    convert::wreq_proxy_from_parts(
        scheme,
        host,
        port,
        credentials,
        "the egress address is not a proxy URL",
        "the egress credentials were refused",
    )
    .map_err(MitmError::Egress)
}

/// Chrome's spelling of a WebSocket handshake field, when `name` is one.
fn websocket_spelling(name: &HeaderName) -> Option<&'static str> {
    WEBSOCKET_SPELLING
        .iter()
        .find(|spelled| spelled.eq_ignore_ascii_case(name.as_str()))
        .copied()
}

/// The measured spelling of every header name the profile's lists hold.
fn spelling_of(profile: &WireFormat) -> HashMap<HeaderName, String> {
    let spec = profile.header_spec();
    [RequestShape::Document, RequestShape::Fetch]
        .into_iter()
        .flat_map(|shape| spec.headers(shape))
        .filter_map(|(name, _)| {
            HeaderName::from_bytes(name.as_bytes())
                .ok()
                .map(|key| (key, name.clone()))
        })
        .collect()
}

/// Splits `"https://host:port"` (or `"https://[ipv6]:port"`) into `(host, port)`.
fn parse_https_origin(origin: &str) -> Option<(&str, u16)> {
    let rest = origin.strip_prefix("https://")?;
    let (raw_host, port_str) = rest.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let host = raw_host
        .strip_prefix('[')
        .and_then(|stripped| stripped.strip_suffix(']'))
        .unwrap_or(raw_host);
    (!host.is_empty()).then_some((host, port))
}

/// What failed, in words.
fn failure_kind(error: &wreq::Error) -> &'static str {
    if destination::is_internal_destination(error) {
        "the destination is a local, private or reserved address"
    } else if error.is_timeout() {
        "the upstream timed out"
    } else if error.is_proxy_connect() {
        "the egress proxy refused the tunnel"
    } else if error.is_tls() {
        "TLS with the upstream failed (certificate verification included)"
    } else if error.is_dns() {
        "the upstream host does not resolve"
    } else if error.is_connect() {
        "the upstream connection failed"
    } else if error.is_body() {
        "a body failed or grew past the limit"
    } else {
        "the upstream request failed"
    }
}

/// The current upstream, behind a lock that is only held to clone or replace the `Arc`.
pub(super) struct UpstreamSlot {
    /// The upstream new requests take.
    current: RwLock<Arc<Upstream>>,
    /// Serialises swaps, so two at once cannot lose one.
    swapping: Mutex<()>,
}

impl UpstreamSlot {
    /// A slot holding `upstream`.
    pub(super) fn new(upstream: Upstream) -> Self {
        Self {
            current: RwLock::new(Arc::new(upstream)),
            swapping: Mutex::new(()),
        }
    }

    /// The upstream new requests take.
    pub(super) fn current(&self) -> Arc<Upstream> {
        Arc::clone(&read_locked(&self.current))
    }

    /// Puts `upstream` in place; requests that hold the old one finish on it.
    fn replace(&self, upstream: Upstream) {
        *write_locked(&self.current) = Arc::new(upstream);
    }

    /// Builds an upstream for `egress` with the current profile and puts it in place. Returns
    /// the egress keys before and after.
    pub(super) fn swap_egress(
        &self,
        egress: Option<ProxyRoute>,
        options: &MitmOptions,
    ) -> Result<(Option<ProxyKey>, Option<ProxyKey>), MitmError> {
        let _swapping = locked(&self.swapping);
        let old = self.current();
        let next = Upstream::build(old.profile.clone(), egress, options)?;
        let to = next.egress_key();
        self.replace(next);
        Ok((old.egress_key(), to))
    }

    /// Builds an upstream for `profile` with the current egress and puts it in place.
    pub(super) fn swap_wire_format(
        &self,
        profile: WireFormat,
        options: &MitmOptions,
    ) -> Result<(), MitmError> {
        let _swapping = locked(&self.swapping);
        let old = self.current();
        let next = Upstream::build(profile, old.egress.clone(), options)?;
        self.replace(next);
        Ok(())
    }
}
