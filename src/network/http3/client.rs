//! Native in-process HTTP/3 client and options backed by `phantom-http`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use phantom::{
    Client, ContentDecoding, HttpProtocol, RedirectPolicy, RequestBuilder, RequestHeader,
    RequestTimeouts, ResponseInfo,
};
use seleniumbase_rs::browser::config::Browser;
use tokio::sync::RwLock;

use crate::identity::fingerprint::{BrowserBrand, BrowserType, OsType};
use crate::network::DEFAULT_TIMEOUT;
use crate::network::convert::SENSITIVE_HEADERS;
use crate::network::spec::header_spec;

use super::error::Http3Error;
use super::pool::Http3Pool;
use super::profiles::{DEFAULT_PROFILE, resolve_profile, select_profile_and_defaults};
use super::request::{Http3Request, Http3RequestKind, Http3Response};
use super::route::parse_route;

const MAX_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_BODY_LIMIT: usize = 32 * 1024 * 1024;
const MAX_ROUTE_CLIENTS: usize = 16;
const RETAINED_H3_CONNECTIONS: NonZeroUsize = match NonZeroUsize::new(8) {
    Some(count) => count,
    None => NonZeroUsize::MIN,
};

type HeaderPair = (String, String);
type RouteKey = (Http3RequestKind, Option<String>);
type RouteClientEntry = (Client, Arc<[HeaderPair]>);

/// Configuration for an in-process [`Http3Client`] or [`Http3Pool`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct Http3Options {
    profile: Option<String>,
    request_kind: Option<Http3RequestKind>,
    root_cert_der: Option<PathBuf>,
    root_cert_der_bytes: Vec<Vec<u8>>,
    resolve: Vec<(String, IpAddr)>,
    proxy: Option<String>,
    default_headers: Vec<HeaderPair>,
    default_timeout: Option<Duration>,
}

impl Http3Options {
    /// Creates default HTTP/3 options using the default browser catalog profile.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `phantom-profile` selector, such as `chrome-159-macos` (the default).
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// Returns the compiled catalog selector that these options resolve to.
    #[must_use]
    pub fn resolved_profile(&self) -> &'static str {
        resolve_profile(self.profile.as_deref().unwrap_or(DEFAULT_PROFILE))
    }

    /// Sets the profile to match the specified browser family, major version, and operating system.
    pub fn for_browser(mut self, browser: BrowserType, major: u32, os: OsType) -> Self {
        let family = match browser {
            BrowserType::Firefox => "firefox",
            BrowserType::Safari | BrowserType::MobileSafari => "safari",
            BrowserType::Chromium => "chrome",
        };
        let os_slug = os_slug_for(
            os,
            if browser.is_webkit() {
                EngineClass::WebKit
            } else {
                EngineClass::Other
            },
        );
        self.profile = Some(format!("{family}-{major}-{os_slug}"));
        self
    }

    /// Sets the profile to match a specific [`BrowserBrand`], major version, and operating system.
    pub fn for_browser_brand(mut self, brand: BrowserBrand, major: u32, os: OsType) -> Self {
        let family = match brand {
            BrowserBrand::Chrome => "chrome",
            BrowserBrand::Edge => "edge",
            BrowserBrand::Brave => "brave",
            BrowserBrand::Opera => "opera",
            BrowserBrand::Vivaldi => "vivaldi",
            BrowserBrand::Firefox => "firefox",
            BrowserBrand::Safari => "safari",
        };
        let os_slug = os_slug_for(
            os,
            if brand.is_webkit() {
                EngineClass::WebKit
            } else {
                EngineClass::Other
            },
        );
        self.profile = Some(format!("{family}-{major}-{os_slug}"));
        self
    }

    /// Sets the profile to match the specified Chromium major and operating system.
    pub fn for_version(self, major: u32, os: OsType) -> Self {
        self.for_browser(BrowserType::Chromium, major, os)
    }

    /// Sets the profile to match a [`Fingerprint`](crate::identity::Fingerprint).
    pub fn for_fingerprint(self, fingerprint: &crate::identity::Fingerprint) -> Self {
        let brand = fingerprint.browser_brand();
        let os = fingerprint.os_type();
        let ua = fingerprint.user_agent().value().map_or("", String::as_str);
        let browser = match brand {
            BrowserBrand::Chrome => Browser::Chrome,
            BrowserBrand::Edge => Browser::Edge,
            BrowserBrand::Brave => Browser::Brave,
            BrowserBrand::Opera => Browser::Opera,
            BrowserBrand::Vivaldi => Browser::Vivaldi,
            BrowserBrand::Firefox => Browser::Firefox,
            BrowserBrand::Safari => Browser::Safari,
        };
        let major = header_spec::browser_major(ua, browser)
            .or_else(|| match brand {
                BrowserBrand::Opera | BrowserBrand::Safari => None,
                BrowserBrand::Chrome
                | BrowserBrand::Edge
                | BrowserBrand::Brave
                | BrowserBrand::Vivaldi
                | BrowserBrand::Firefox => fingerprint.core_version(),
            })
            .unwrap_or_else(|| default_major_for_brand(brand));
        self.for_browser_brand(brand, major, os)
    }

    /// Sets the request header template category (`navigation` or `subresource`).
    pub fn request_kind(mut self, kind: Http3RequestKind) -> Self {
        self.request_kind = Some(kind);
        self
    }

    /// Trusts an additional root certificate loaded from a DER file (for local test servers).
    pub fn root_cert_der(mut self, path: impl Into<PathBuf>) -> Self {
        self.root_cert_der = Some(path.into());
        self
    }

    /// Trusts an additional in-memory DER root certificate (for local test servers or MITM CAs).
    pub fn root_cert_der_bytes(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.root_cert_der_bytes.push(der.into());
        self
    }

    /// Pins a fixed address for `host` (for local test servers).
    pub fn resolve(mut self, host: impl Into<String>, ip: IpAddr) -> Self {
        self.resolve.push((host.into(), ip));
        self
    }

    /// Sets a default proxy route (SOCKS5 UDP relay or CONNECT-UDP / MASQUE).
    pub fn proxy(mut self, proxy: impl Into<String>) -> Self {
        self.proxy = Some(proxy.into());
        self
    }

    /// Routes QUIC datagrams through a SOCKS5 UDP relay (`socks5://` or `socks5h://`).
    ///
    /// Bare `host:port` values default to `socks5h://` so target hostnames resolve at the proxy.
    pub fn socks5(mut self, proxy: impl Into<String>) -> Self {
        let raw = proxy.into();
        let normalized = if raw.contains("://") {
            raw
        } else {
            format!("socks5h://{raw}")
        };
        self.proxy = Some(normalized);
        self
    }

    /// Routes QUIC datagrams through an RFC 9298 CONNECT-UDP (MASQUE) endpoint or URI template.
    ///
    /// Bare `host:port` values default to `connect-udp://host:port`.
    pub fn connect_udp(mut self, template: impl Into<String>) -> Self {
        let raw = template.into();
        let normalized = if raw.contains("://") {
            raw
        } else {
            format!("connect-udp://{raw}")
        };
        self.proxy = Some(normalized);
        self
    }

    /// Adds a default header merged into every request sent by clients created from these options.
    pub fn default_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.default_headers.push((name.into(), value.into()));
        self
    }

    /// Adds multiple default headers merged into every request.
    pub fn default_headers<I, K, V>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.default_headers
            .extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    /// Sets a default `user-agent` header for every request.
    pub fn user_agent(self, ua: impl Into<String>) -> Self {
        self.default_header("user-agent", ua)
    }

    /// Sets a default per-request timeout applied when a request does not specify its own.
    pub fn default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = Some(timeout);
        self
    }

    /// Builds a reusable [`Http3Pool`] for these options.
    #[must_use]
    pub fn pool(self, max_idle: usize) -> Http3Pool {
        Http3Pool::with_max_idle(self, max_idle)
    }

    fn effective_profile(&self) -> &str {
        self.profile.as_deref().unwrap_or(DEFAULT_PROFILE)
    }

    fn effective_request_kind(&self) -> Http3RequestKind {
        self.request_kind.unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EngineClass {
    WebKit,
    Other,
}

const fn os_slug_for(os: OsType, engine: EngineClass) -> &'static str {
    match os {
        OsType::Windows => "windows",
        OsType::Macos => "macos",
        OsType::Linux => "linux",
        OsType::Android => "android",
        OsType::Ios => match engine {
            EngineClass::WebKit => "ios",
            EngineClass::Other => "macos",
        },
    }
}

const fn default_major_for_brand(brand: BrowserBrand) -> u32 {
    match brand {
        BrowserBrand::Chrome | BrowserBrand::Vivaldi => 159,
        BrowserBrand::Edge | BrowserBrand::Firefox => 157,
        BrowserBrand::Brave => 158,
        BrowserBrand::Opera => 139,
        BrowserBrand::Safari => 26,
    }
}

fn load_root_certs(options: &Http3Options) -> Result<Vec<Vec<u8>>, Http3Error> {
    let mut certs = options.root_cert_der_bytes.clone();
    if let Some(path) = &options.root_cert_der {
        certs.push(std::fs::read(path)?);
    }
    Ok(certs)
}

fn build_phantom_h3_client(
    options: &Http3Options,
    root_certs: &[Vec<u8>],
    request_kind: Http3RequestKind,
    proxy_override: Option<&str>,
) -> Result<(Client, Vec<HeaderPair>), Http3Error> {
    let (profile, required_fallbacks) =
        select_profile_and_defaults(options.effective_profile(), request_kind)?;
    let mut builder = Client::builder(profile)
        .request_timeouts(RequestTimeouts::new().total(MAX_TIMEOUT))
        .redirect_policy(RedirectPolicy::none())
        .max_http3_connections_per_origin(NonZeroUsize::MIN)
        .max_retained_http3_connections(RETAINED_H3_CONNECTIONS);
    for der in root_certs {
        builder = builder
            .add_root_certificate_der(der.clone())
            .add_proxy_root_certificate_der(der.clone());
    }
    for (host, ip) in &options.resolve {
        builder = builder.resolve(host.as_str(), [*ip]);
    }
    let effective_proxy = proxy_override.or(options.proxy.as_deref());
    if let Some(spec) = effective_proxy {
        let route = parse_route(spec)?;
        builder = builder.route(route);
    }
    let client = builder
        .build()
        .map_err(|error| Http3Error::ClientBuild(Box::new(error)))?;
    Ok((client, required_fallbacks))
}

struct RouteClientPool {
    options: Http3Options,
    effective_profile: &'static str,
    root_certs: Vec<Vec<u8>>,
    default_client: Client,
    required_fallbacks: Arc<[HeaderPair]>,
    by_route: HashMap<RouteKey, RouteClientEntry>,
    route_order: VecDeque<RouteKey>,
}

impl std::fmt::Debug for RouteClientPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteClientPool")
            .field("effective_profile", &self.effective_profile)
            .field("cached_routes", &self.by_route.len())
            .finish_non_exhaustive()
    }
}

impl RouteClientPool {
    fn new(options: Http3Options) -> Result<Self, Http3Error> {
        let effective_profile = options.resolved_profile();
        let root_certs = load_root_certs(&options)?;
        let (default_client, required_fallbacks) = build_phantom_h3_client(
            &options,
            &root_certs,
            options.effective_request_kind(),
            None,
        )?;
        Ok(Self {
            options,
            effective_profile,
            root_certs,
            default_client,
            required_fallbacks: Arc::from(required_fallbacks),
            by_route: HashMap::new(),
            route_order: VecDeque::new(),
        })
    }

    fn effective_proxy<'a>(&self, request_proxy: Option<&'a str>) -> Option<&'a str> {
        request_proxy.filter(|spec| Some(*spec) != self.options.proxy.as_deref())
    }

    fn cached_client(
        &self,
        request_kind: Http3RequestKind,
        request_proxy: Option<&str>,
    ) -> Option<RouteClientEntry> {
        let effective_proxy = self.effective_proxy(request_proxy);
        if request_kind == self.options.effective_request_kind() && effective_proxy.is_none() {
            return Some((
                self.default_client.clone(),
                Arc::clone(&self.required_fallbacks),
            ));
        }
        let key = (request_kind, effective_proxy.map(str::to_owned));
        self.by_route
            .get(&key)
            .map(|(client, fallbacks)| (client.clone(), Arc::clone(fallbacks)))
    }

    fn client_for(
        &mut self,
        request_kind: Http3RequestKind,
        request_proxy: Option<&str>,
    ) -> Result<RouteClientEntry, Http3Error> {
        if let Some(cached) = self.cached_client(request_kind, request_proxy) {
            return Ok(cached);
        }
        let effective_proxy = self.effective_proxy(request_proxy);
        let (client, fallbacks) = build_phantom_h3_client(
            &self.options,
            &self.root_certs,
            request_kind,
            effective_proxy,
        )?;
        let entry: RouteClientEntry = (client, Arc::from(fallbacks));
        let key = (request_kind, effective_proxy.map(str::to_owned));
        let cloned = (entry.0.clone(), Arc::clone(&entry.1));
        if let Some(slot) = self.by_route.get_mut(&key) {
            *slot = entry;
            return Ok(cloned);
        }
        while self.by_route.len() >= MAX_ROUTE_CLIENTS {
            let Some(oldest) = self.route_order.pop_front() else {
                break;
            };
            self.by_route.remove(&oldest);
        }
        self.route_order.push_back(key.clone());
        self.by_route.insert(key, entry);
        Ok(cloned)
    }
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn protocol_name(info: Option<&ResponseInfo>) -> String {
    match info.map(|info| format!("{:?}", info.protocol())) {
        Some(name) if name == "Http3" => "h3".to_owned(),
        Some(name) if name == "Http2" => "h2".to_owned(),
        Some(name) if name == "Http1" => "http/1.1".to_owned(),
        Some(name) => name.to_lowercase(),
        None => "h3".to_owned(),
    }
}

fn canonical_alt_host(url: &str) -> Result<String, Http3Error> {
    let uri = url.parse::<http::Uri>()?;
    let raw_host = uri.host().ok_or_else(|| Http3Error::Failed {
        kind: "request".to_owned(),
        message: "url has no host for alt_port".to_owned(),
    })?;
    if let Some(bracketed) = raw_host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let ipv6: Ipv6Addr = bracketed.parse()?;
        return Ok(ipv6.to_string());
    }
    Ok(raw_host.to_ascii_lowercase())
}

fn apply_alt_port(
    builder: RequestBuilder,
    url: &str,
    alt_port: Option<u16>,
) -> Result<RequestBuilder, Http3Error> {
    let Some(port) = alt_port else {
        return Ok(builder);
    };
    if port == 0 {
        return Err(Http3Error::Failed {
            kind: "request".to_owned(),
            message: "alt_port must be nonzero".to_owned(),
        });
    }
    let host = canonical_alt_host(url)?;
    Ok(builder.alt_svc_alternative(&host, port))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AltSvcRouting {
    DefaultPort,
    AlternativePort,
}

fn should_forward_header(name: &str, routing: AltSvcRouting) -> bool {
    if name.eq_ignore_ascii_case("host") {
        return false;
    }
    !(routing == AltSvcRouting::AlternativePort && name.eq_ignore_ascii_case("alt-used"))
}

fn make_request_header(name: &str, value: &str) -> RequestHeader {
    let lower = name.to_ascii_lowercase();
    let sensitive = SENSITIVE_HEADERS.contains(&lower.as_str());
    let header = RequestHeader::new(lower, value);
    if sensitive {
        header.sensitive()
    } else {
        header
    }
}

fn apply_merged_headers(
    mut builder: RequestBuilder,
    default_headers: &[HeaderPair],
    request_headers: Vec<HeaderPair>,
    fallbacks: &[HeaderPair],
    alt_routing: AltSvcRouting,
) -> RequestBuilder {
    let mut merged = Vec::with_capacity(default_headers.len() + request_headers.len());
    for (name, value) in default_headers {
        if !request_headers
            .iter()
            .any(|(req_name, _)| req_name.eq_ignore_ascii_case(name))
        {
            merged.push((name.clone(), value.clone()));
        }
    }
    merged.extend(request_headers);

    for (req_name, fallback_val) in fallbacks {
        if should_forward_header(req_name, alt_routing)
            && !merged
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(req_name))
        {
            builder = builder.header(make_request_header(req_name, fallback_val));
        }
    }
    for (name, value) in merged {
        if should_forward_header(&name, alt_routing) {
            builder = builder.header(make_request_header(&name, &value));
        }
    }
    builder
}

async fn execute_h3_request(
    builder: RequestBuilder,
    limit: Duration,
    body_limit: usize,
) -> Result<Http3Response, Http3Error> {
    let response = match tokio::time::timeout(limit, builder.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            return Err(Http3Error::Failed {
                kind: "send".to_owned(),
                message: error_chain(&error),
            });
        }
        Err(_elapsed) => {
            return Err(Http3Error::Failed {
                kind: "timeout".to_owned(),
                message: format!("no response within {} ms", limit.as_millis()),
            });
        }
    };

    let status = response.status().as_u16();
    let protocol = protocol_name(response.extensions().get::<ResponseInfo>());
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let body = match tokio::time::timeout(
        limit,
        response.into_body().collect_with_limit(body_limit),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes.to_vec(),
        Ok(Err(error)) => {
            return Err(Http3Error::Failed {
                kind: "body".to_owned(),
                message: error_chain(&error),
            });
        }
        Err(_elapsed) => {
            return Err(Http3Error::Failed {
                kind: "timeout".to_owned(),
                message: format!("body timed out within {} ms", limit.as_millis()),
            });
        }
    };

    Ok(Http3Response {
        status,
        protocol,
        headers,
        body,
    })
}

/// Native in-process HTTP/3 client multiplexing concurrent QUIC streams over `phantom-http`.
#[derive(Clone, Debug)]
pub struct Http3Client {
    pool: Arc<RwLock<RouteClientPool>>,
    default_headers: Arc<[HeaderPair]>,
    default_timeout: Option<Duration>,
    default_request_kind: Http3RequestKind,
}

impl Http3Client {
    /// Builds an in-process HTTP/3 client from `options`.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::Io`] if a root certificate file cannot be read, or
    /// [`Http3Error::Profile`] / [`Http3Error::ProfileCatalog`] / [`Http3Error::Proxy`] /
    /// [`Http3Error::Socks5Proxy`] / [`Http3Error::ConnectUdpProxy`] /
    /// [`Http3Error::ClientBuild`] if the underlying `phantom::Client` cannot be constructed.
    pub fn start(options: &Http3Options) -> Result<Self, Http3Error> {
        let pool = RouteClientPool::new(options.clone())?;
        Ok(Self {
            pool: Arc::new(RwLock::new(pool)),
            default_headers: Arc::from(options.default_headers.as_slice()),
            default_timeout: options.default_timeout,
            default_request_kind: options.effective_request_kind(),
        })
    }

    async fn resolve_client(
        &self,
        request_kind: Http3RequestKind,
        request_proxy: Option<&str>,
    ) -> Result<RouteClientEntry, Http3Error> {
        {
            let guard = self.pool.read().await;
            if let Some(cached) = guard.cached_client(request_kind, request_proxy) {
                return Ok(cached);
            }
        }
        let mut guard = self.pool.write().await;
        guard.client_for(request_kind, request_proxy)
    }

    /// Always returns `true` for a live in-process HTTP/3 client.
    #[must_use]
    pub const fn is_alive(&self) -> bool {
        true
    }

    /// Verifies the in-process HTTP/3 client is ready without touching the network.
    ///
    /// # Errors
    ///
    /// Currently infallible for an initialized in-process client.
    pub async fn ping(&self) -> Result<(), Http3Error> {
        let _guard = self.pool.read().await;
        Ok(())
    }

    /// Sends a `GET` request for `url` using this client's defaults.
    ///
    /// # Errors
    ///
    /// See [`Self::send`].
    pub async fn get(&self, url: impl Into<String>) -> Result<Http3Response, Http3Error> {
        self.send(Http3Request::get(url)).await
    }

    /// Serializes `payload` as JSON and sends a `POST` request to `url`.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::Json`] on JSON serialization failure or any [`Self::send`] error.
    pub async fn post_json<T: serde::Serialize>(
        &self,
        url: impl Into<String>,
        payload: &T,
    ) -> Result<Http3Response, Http3Error> {
        let req = build_json_post(url, payload)?;
        self.send(req).await
    }

    /// Sends `request` over HTTP/3 and awaits its response.
    ///
    /// # Errors
    ///
    /// Returns [`Http3Error::InvalidUrl`], [`Http3Error::InvalidIpv6Host`], or
    /// [`Http3Error::Failed`] when the request is invalid, fails to send, times out, or exceeds
    /// the body limit.
    pub async fn send(&self, request: Http3Request) -> Result<Http3Response, Http3Error> {
        let method = http::Method::from_bytes(request.method.as_bytes()).map_err(|_bad| {
            Http3Error::Failed {
                kind: "request".to_owned(),
                message: format!("{} is not an HTTP method", request.method),
            }
        })?;
        let request_kind = request.request_kind.unwrap_or(self.default_request_kind);
        let (client, fallbacks) = self
            .resolve_client(request_kind, request.proxy.as_deref())
            .await?;

        let mut builder = client
            .request_with_protocol(HttpProtocol::Http3, method, &request.url)
            .map_err(|error| Http3Error::Failed {
                kind: "request".to_owned(),
                message: error_chain(&error),
            })?;

        let alt_routing = if request.alt_port.is_some() {
            AltSvcRouting::AlternativePort
        } else {
            AltSvcRouting::DefaultPort
        };
        builder = apply_alt_port(builder, &request.url, request.alt_port)?;
        builder = apply_merged_headers(
            builder,
            &self.default_headers,
            request.headers,
            &fallbacks,
            alt_routing,
        );

        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        if let Some(decode_limit) = request.decode_limit {
            builder = builder.content_decoding(ContentDecoding::advertised(
                u64::try_from(decode_limit).unwrap_or(u64::MAX),
            ));
        }

        let limit = request
            .timeout
            .or(self.default_timeout)
            .unwrap_or(DEFAULT_TIMEOUT)
            .min(MAX_TIMEOUT);
        let body_limit = request.max_body.unwrap_or(DEFAULT_BODY_LIMIT);
        execute_h3_request(builder, limit, body_limit).await
    }

    /// Alias for [`Self::send`] retained for callers that previously used concurrent handles.
    ///
    /// # Errors
    ///
    /// See [`Self::send`].
    pub async fn send_concurrent(
        &self,
        request: Http3Request,
    ) -> Result<Http3Response, Http3Error> {
        self.send(request).await
    }
}

pub(super) fn build_json_post<T: serde::Serialize>(
    url: impl Into<String>,
    payload: &T,
) -> Result<Http3Request, Http3Error> {
    Http3Request::post(url)
        .json(payload)
        .map_err(Http3Error::Json)
}
