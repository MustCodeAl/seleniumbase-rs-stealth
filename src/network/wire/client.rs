//! Opaque `rama 0.6` + BoringSSL [`WireClient`] and [`WireClientBuilder`].
//!
//! Zero `rama` types are exposed in the public API of this module.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef as _;
use rama::graceful::{Scope, WeakScope};
use rama::http::body::util::BodyExt as _;
use rama::http::client::EasyHttpWebClient;
use rama::http::conn::{H2ClientContextParams, TargetHttpVersion};
use rama::http::layer::decompression::DecompressionLayer;
use rama::http::{
    Body as RamaBody, HeaderMap as RamaHeaderMap, HeaderName as RamaHeaderName,
    HeaderValue as RamaHeaderValue, Request as RamaRequest, Response as RamaResponse,
    Version as RamaVersion,
};
use rama::layer::timeout::Timeout;
use rama::layer::{IntoErrLayer, MapInputLayer};
use rama::net::address::{ProxyAddress, ProxyProtocol};
use rama::net::client::ProxyRoute as RamaProxyRoute;
use rama::net::tls::TlsAlpn;
use rama::service::BoxService;
use rama::tls::boring::client::BoringClientConfigExt;
use rama::tls::boring::core::x509::X509;
use rama::tls::boring::core::x509::store::X509StoreBuilder;
use rama::tls::client::TlsClientConfig;
use rama::{Layer as _, Service};

use super::{WireClientError, WireProtocol, WireRequest, WireResponse};
use crate::network::DEFAULT_TIMEOUT;
use crate::network::convert::{
    ConvertError, RamaHttp2Profile, rama_proxy_address, validate_wire_headers,
};
use crate::network::mitm::destination::PublicOnly;
use crate::network::policy::{Http3Policy, NetworkAccess};
use crate::network::proxy::route::ProxyRoute;
use crate::network::spec::h2_spec::INITIAL_CONNECTION_WINDOW;

/// Opaque builder for [`WireClient`].
#[derive(Debug, Clone)]
pub struct WireClientBuilder {
    tls_cfg: TlsClientConfig,
    h2_cfg: RamaHttp2Profile,
    proxy: Option<ProxyAddress>,
    connect_timeout: Duration,
    request_timeout: Duration,
    trust_roots_der: Vec<Vec<u8>>,
    root_cert_path: Option<PathBuf>,
    resolve_overrides: Vec<(String, SocketAddr)>,
    bypass_hosts: Vec<String>,
    network_access: Option<NetworkAccess>,
    http3: Http3Policy,
}

impl WireClientBuilder {
    pub(super) fn new(tls_cfg: TlsClientConfig, h2_cfg: RamaHttp2Profile) -> Self {
        Self {
            tls_cfg,
            h2_cfg,
            proxy: None,
            connect_timeout: Duration::from_secs(10),
            request_timeout: DEFAULT_TIMEOUT,
            trust_roots_der: Vec::new(),
            root_cert_path: None,
            resolve_overrides: Vec::new(),
            bypass_hosts: Vec::new(),
            network_access: None,
            http3: Http3Policy::Auto,
        }
    }

    /// Routes connections through `route` (HTTP, HTTPS, SOCKS5, SOCKS5H, or MASQUE).
    ///
    /// # Errors
    ///
    /// Returns [`ConvertError::InvalidProxy`] if `route` cannot be encoded.
    pub fn proxy(mut self, route: &ProxyRoute) -> Result<Self, ConvertError> {
        self.proxy = Some(rama_proxy_address(route)?);
        Ok(self)
    }

    /// Sets the TCP/TLS connect timeout.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Adds a DER-encoded custom trust root (for local MITM / test servers).
    #[must_use]
    pub fn add_root_cert_der(mut self, der: Vec<u8>) -> Self {
        self.trust_roots_der.push(der);
        self
    }

    /// Sets a path to a DER root certificate file.
    #[must_use]
    pub fn root_cert_path(mut self, path: PathBuf) -> Self {
        self.root_cert_path = Some(path);
        self
    }

    /// Pins a hostname to a fixed socket address (for offline wire tests).
    #[must_use]
    pub fn resolve(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
        self.resolve_overrides.push((host.into(), addr));
        self
    }

    /// Sets the HTTP/3 negotiation policy (defaults to [`Http3Policy::Auto`]).
    #[must_use]
    pub fn http3(mut self, policy: Http3Policy) -> Self {
        self.http3 = policy;
        self
    }

    /// Sets hostnames that bypass the configured egress proxy.
    #[must_use]
    pub(crate) fn bypass_hosts(mut self, hosts: Vec<String>) -> Self {
        self.bypass_hosts = hosts;
        self
    }

    /// Attaches a DNS-layer [`NetworkAccess`] filter (used by [`MitmProxy`](crate::network::mitm::MitmProxy)).
    #[must_use]
    pub(crate) fn network_access(mut self, access: NetworkAccess) -> Self {
        self.network_access = Some(access);
        self
    }

    /// Replaces the compiled TLS configuration (used internally for HTTP/1.1 WebSocket TLS).
    #[must_use]
    pub(crate) fn with_tls_override(mut self, tls_cfg: TlsClientConfig) -> Self {
        self.tls_cfg = tls_cfg;
        self
    }

    /// Builds the unified [`WireClient`] backed by `rama`'s `EasyHttpWebClient`.
    ///
    /// # Errors
    ///
    /// Returns [`WireClientError`] when custom trust roots cannot be loaded.
    pub fn build(mut self) -> Result<WireClient, WireClientError> {
        if let Some(path) = &self.root_cert_path {
            let der = std::fs::read(path).map_err(WireClientError::invalid_request)?;
            self.trust_roots_der.push(der);
        }
        if !self.trust_roots_der.is_empty() {
            let mut store = X509StoreBuilder::new().map_err(WireClientError::transport)?;
            for der in &self.trust_roots_der {
                let cert = X509::from_der(der).map_err(WireClientError::invalid_request)?;
                store.add_cert(cert).map_err(WireClientError::transport)?;
            }
            self.tls_cfg
                .set_server_verify_cert_store(Arc::new(store.build()));
        }

        let scope = Scope::new();
        let weak_scope = scope.clone_weak();
        let custom_dns = build_custom_dns(&self.resolve_overrides, self.network_access.as_ref());
        let inner = build_rama_client(
            weak_scope,
            self.tls_cfg.clone(),
            self.http3,
            custom_dns,
            self.connect_timeout,
        );

        Ok(WireClient {
            _scope: Arc::new(scope),
            inner: Arc::new(inner),
            tls_cfg: self.tls_cfg,
            h2_cfg: self.h2_cfg,
            proxy: self.proxy,
            bypass_hosts: self.bypass_hosts,
            request_timeout: self.request_timeout,
            http3: self.http3,
        })
    }
}

fn build_custom_dns(
    overrides: &[(String, SocketAddr)],
    access: Option<&NetworkAccess>,
) -> Option<PublicOnly> {
    let needs_filter = access.is_some_and(|policy| !policy.allows_all_private());
    if overrides.is_empty() && !needs_filter {
        return None;
    }
    let effective_access = access.cloned().unwrap_or(NetworkAccess::AllowPrivate);
    Some(PublicOnly::system_with_access(effective_access, overrides))
}

fn build_rama_client(
    weak_scope: WeakScope,
    tls_cfg: TlsClientConfig,
    http3: Http3Policy,
    custom_dns: Option<PublicOnly>,
    connect_timeout: Duration,
) -> BoxService<RamaRequest, RamaResponse, BoxError> {
    match http3 {
        Http3Policy::Disabled => {
            build_tcp_only_client(weak_scope, tls_cfg, custom_dns, connect_timeout)
        }
        Http3Policy::Force => {
            build_quic_only_client(weak_scope, tls_cfg, custom_dns, connect_timeout)
        }
        Http3Policy::Auto | Http3Policy::Prefer => {
            build_transport_client(weak_scope, tls_cfg, custom_dns, connect_timeout)
        }
    }
}

fn build_tcp_only_client(
    weak_scope: WeakScope,
    tls_cfg: TlsClientConfig,
    custom_dns: Option<PublicOnly>,
    connect_timeout: Duration,
) -> BoxService<RamaRequest, RamaResponse, BoxError> {
    let base = EasyHttpWebClient::connector_builder(weak_scope).with_default_tcp_connector();
    if let Some(resolver) = custom_dns {
        let connector = base
            .with_dns_address_resolver(resolver)
            .with_default_proxy_support::<RamaBody>()
            .with_tls_support_using_boringssl_and_default_http_version(
                tls_cfg,
                RamaVersion::HTTP_11,
            )
            .with_default_http_connector::<RamaBody>()
            .with_default_connection_pool()
            .build_connector();
        IntoErrLayer::into_box_error()
            .into_layer(
                EasyHttpWebClient::new(Timeout::new(connector, connect_timeout))
                    .with_jit_layer(MapInputLayer::new(adapt_request_for_negotiated_version)),
            )
            .boxed()
    } else {
        let connector = base
            .with_default_dns_connector()
            .with_default_proxy_support::<RamaBody>()
            .with_tls_support_using_boringssl_and_default_http_version(
                tls_cfg,
                RamaVersion::HTTP_11,
            )
            .with_default_http_connector::<RamaBody>()
            .with_default_connection_pool()
            .build_connector();
        IntoErrLayer::into_box_error()
            .into_layer(
                EasyHttpWebClient::new(Timeout::new(connector, connect_timeout))
                    .with_jit_layer(MapInputLayer::new(adapt_request_for_negotiated_version)),
            )
            .boxed()
    }
}

fn build_transport_client(
    weak_scope: WeakScope,
    tls_cfg: TlsClientConfig,
    custom_dns: Option<PublicOnly>,
    connect_timeout: Duration,
) -> BoxService<RamaRequest, RamaResponse, BoxError> {
    let base = EasyHttpWebClient::connector_builder(weak_scope).with_default_transport_connector();
    if let Some(resolver) = custom_dns {
        let connector = base
            .with_dns_address_resolver(resolver)
            .with_default_proxy_support::<RamaBody>()
            .with_tls_support_using_boringssl_and_default_http_version(
                tls_cfg,
                RamaVersion::HTTP_11,
            )
            .with_default_http_connector::<RamaBody>()
            .with_default_connection_pool()
            .build_connector();
        IntoErrLayer::into_box_error()
            .into_layer(
                EasyHttpWebClient::new(Timeout::new(connector, connect_timeout))
                    .with_jit_layer(MapInputLayer::new(adapt_request_for_negotiated_version)),
            )
            .boxed()
    } else {
        let connector = base
            .with_default_dns_connector()
            .with_default_proxy_support::<RamaBody>()
            .with_tls_support_using_boringssl_and_default_http_version(
                tls_cfg,
                RamaVersion::HTTP_11,
            )
            .with_default_http_connector::<RamaBody>()
            .with_default_connection_pool()
            .build_connector();
        IntoErrLayer::into_box_error()
            .into_layer(
                EasyHttpWebClient::new(Timeout::new(connector, connect_timeout))
                    .with_jit_layer(MapInputLayer::new(adapt_request_for_negotiated_version)),
            )
            .boxed()
    }
}

fn build_quic_only_client(
    weak_scope: WeakScope,
    tls_cfg: TlsClientConfig,
    custom_dns: Option<PublicOnly>,
    connect_timeout: Duration,
) -> BoxService<RamaRequest, RamaResponse, BoxError> {
    let base = EasyHttpWebClient::connector_builder(weak_scope).with_default_quic_connector();
    if let Some(resolver) = custom_dns {
        let connector = base
            .with_dns_address_resolver(resolver)
            .with_default_proxy_support::<RamaBody>()
            .with_tls_support_using_boringssl(tls_cfg)
            .with_default_http_connector::<RamaBody>()
            .with_default_connection_pool()
            .build_connector();
        IntoErrLayer::into_box_error()
            .into_layer(
                EasyHttpWebClient::new(Timeout::new(connector, connect_timeout))
                    .with_jit_layer(MapInputLayer::new(adapt_request_for_negotiated_version)),
            )
            .boxed()
    } else {
        let connector = base
            .with_default_dns_connector()
            .with_default_proxy_support::<RamaBody>()
            .with_tls_support_using_boringssl(tls_cfg)
            .with_default_http_connector::<RamaBody>()
            .with_default_connection_pool()
            .build_connector();
        IntoErrLayer::into_box_error()
            .into_layer(
                EasyHttpWebClient::new(Timeout::new(connector, connect_timeout))
                    .with_jit_layer(MapInputLayer::new(adapt_request_for_negotiated_version)),
            )
            .boxed()
    }
}

/// Opaque HTTP/1.1 + HTTP/2 + HTTP/3 impersonating client backed by `rama 0.6` and BoringSSL.
#[derive(Clone)]
pub struct WireClient {
    _scope: Arc<Scope>,
    inner: Arc<BoxService<RamaRequest, RamaResponse, BoxError>>,
    tls_cfg: TlsClientConfig,
    h2_cfg: RamaHttp2Profile,
    proxy: Option<ProxyAddress>,
    bypass_hosts: Vec<String>,
    request_timeout: Duration,
    http3: Http3Policy,
}

impl std::fmt::Debug for WireClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireClient")
            .field("has_proxy", &self.proxy.is_some())
            .field("request_timeout", &self.request_timeout)
            .field("http3", &self.http3)
            .finish_non_exhaustive()
    }
}

impl WireClient {
    /// Sends `req` through `rama`, enforcing `max_body_bytes` and `timeout_override`.
    ///
    /// # Errors
    ///
    /// Returns [`WireClientError`] on invalid input, transport error, timeout, or oversized body.
    pub async fn send(
        &self,
        req: WireRequest,
        max_body_bytes: usize,
        timeout_override: Option<Duration>,
    ) -> Result<WireResponse, WireClientError> {
        let want_h3 = self.http3.is_forced() || req.protocol == Some(WireProtocol::Http3);
        if want_h3 {
            self.validate_http3_eligibility(&req.url)?;
        }

        let validated_headers = validate_wire_headers(&req.headers)?;
        let method = rama::http::Method::from_bytes(req.method.as_str().as_bytes())
            .map_err(WireClientError::invalid_request)?;

        let timeout = timeout_override.unwrap_or(self.request_timeout);
        let deadline = tokio::time::Instant::now() + timeout;
        let resp = self
            .serve_decoded_with_policy(
                &method,
                &req.url,
                &validated_headers,
                req.body,
                req.protocol,
                timeout,
            )
            .await?;

        let status =
            StatusCode::from_u16(resp.status().as_u16()).map_err(WireClientError::transport)?;
        let version = map_version_back(resp.version());

        let mut headers = HeaderMap::with_capacity(resp.headers().len());
        for (k, v) in resp.headers() {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_str().as_bytes()),
                HeaderValue::from_bytes(v.as_bytes()),
            ) {
                headers.append(name, val);
            }
        }

        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(frame_res) = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_elapsed| WireClientError::Timeout(timeout))?
        {
            let frame = frame_res.map_err(WireClientError::transport)?;
            if let Some(data) = frame.data_ref() {
                if out.len().saturating_add(data.len()) > max_body_bytes {
                    return Err(WireClientError::BodyTooLarge(max_body_bytes));
                }
                out.extend_from_slice(data);
            }
        }

        Ok(WireResponse {
            status,
            version,
            headers,
            body: Bytes::from(out),
        })
    }

    /// Sends a pre-built `rama` request without buffering or decompressing its response body.
    pub(crate) async fn send_streaming(
        &self,
        mut req: RamaRequest,
        protocol: Option<WireProtocol>,
        timeout_override: Option<Duration>,
    ) -> Result<RamaResponse, WireClientError> {
        ensure_host_first(&mut req);
        self.attach_extensions(&req, protocol);
        let timeout = timeout_override.unwrap_or(self.request_timeout);
        tokio::time::timeout(timeout, self.inner.serve(req))
            .await
            .map_err(|_elapsed| WireClientError::Timeout(timeout))?
            .map_err(WireClientError::transport)
    }

    /// Executes a raw `rama` HTTP/1.1 request through the underlying client (for MITM WebSocket upgrade).
    pub(crate) async fn serve_raw_http1(
        &self,
        mut req: RamaRequest,
    ) -> Result<RamaResponse, BoxError> {
        ensure_host_first(&mut req);
        self.attach_extensions(&req, Some(WireProtocol::Http1));
        self.inner.serve(req).await
    }

    /// Returns the compiled BoringSSL client configuration for QUIC MITM egress.
    pub(crate) fn tls_client_config(&self) -> TlsClientConfig {
        self.tls_cfg.clone()
    }

    fn validate_http3_eligibility(&self, url: &str) -> Result<(), WireClientError> {
        if !self.http3.allows_http3() {
            return Err(WireClientError::transport(
                "HTTP/3 is disabled by Http3Policy::Disabled",
            ));
        }
        if !url.starts_with("https://") && !url.starts_with("HTTPS://") {
            return Err(WireClientError::transport(
                "HTTP/3 requires an https:// URL",
            ));
        }
        if let Some(proxy) = &self.proxy
            && let ProxyProtocol::Http {
                path_template: None,
                ..
            } = &proxy.protocol
        {
            return Err(WireClientError::transport(
                "HTTP/3 cannot tunnel over a TCP-only HTTP proxy without MASQUE",
            ));
        }
        Ok(())
    }

    fn build_rama_request(
        &self,
        method: &rama::http::Method,
        url: &str,
        headers: &[(rama::http::HeaderName, rama::http::HeaderValue)],
        body: Option<Bytes>,
        protocol: Option<WireProtocol>,
    ) -> Result<RamaRequest, WireClientError> {
        let body = body.map_or_else(RamaBody::empty, RamaBody::from);
        let mut rama_req = RamaRequest::builder()
            .method(method.clone())
            .uri(url)
            .body(body)
            .map_err(WireClientError::invalid_request)?;
        for (name, value) in headers {
            rama_req.headers_mut().append(name.clone(), value.clone());
        }
        self.attach_extensions(&rama_req, protocol);
        Ok(rama_req)
    }

    fn is_bypassed(&self, req: &RamaRequest) -> bool {
        if self.bypass_hosts.is_empty() {
            return false;
        }
        let Some(authority) = req.uri().authority() else {
            return false;
        };
        let host = authority.host().to_str();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        self.bypass_hosts.iter().any(|rule| {
            let trimmed = rule.trim();
            if trimmed == "*" {
                return true;
            }
            let suffix = trimmed
                .strip_prefix("*.")
                .or_else(|| trimmed.strip_prefix('.'));
            match suffix {
                Some(domain) => {
                    host.eq_ignore_ascii_case(domain)
                        || host
                            .len()
                            .checked_sub(domain.len() + 1)
                            .is_some_and(|dot_idx| {
                                host.as_bytes().get(dot_idx) == Some(&b'.')
                                    && host
                                        .get(dot_idx + 1..)
                                        .is_some_and(|tail| tail.eq_ignore_ascii_case(domain))
                            })
                }
                None => host.eq_ignore_ascii_case(trimmed),
            }
        })
    }

    fn attach_extensions(&self, req: &RamaRequest, protocol: Option<WireProtocol>) {
        // Initial connection window is fixed to 65,535 so `rama-http-core`'s 5 MiB default
        // does not emit a second WINDOW_UPDATE on top of `early_frames`.
        let h2_params = H2ClientContextParams {
            initial_settings: Some(Arc::new(self.h2_cfg.initial_settings.clone())),
            headers_pseudo_order: Some(self.h2_cfg.pseudo_header_order.clone()),
            replay_early_frames: Some(Arc::from(self.h2_cfg.early_frames.clone())),
            init_connection_window_size: Some(INITIAL_CONNECTION_WINDOW),
            adaptive_window: Some(false),
            ..Default::default()
        };
        req.extensions().insert(h2_params);
        req.extensions()
            .insert(self.h2_cfg.pseudo_header_order.clone());
        if let Some(priority) = self.h2_cfg.headers_priority {
            req.extensions().insert(priority);
        }
        if let Some(proxy) = &self.proxy
            && !self.is_bypassed(req)
        {
            req.extensions()
                .insert(RamaProxyRoute::Proxy(proxy.clone()));
        }
        match protocol {
            Some(WireProtocol::Http1) => {
                req.extensions()
                    .insert(TargetHttpVersion(RamaVersion::HTTP_11));
                req.extensions().insert(TlsAlpn::http_1());
            }
            Some(WireProtocol::Http2) => {
                req.extensions()
                    .insert(TargetHttpVersion(RamaVersion::HTTP_2));
                req.extensions().insert(TlsAlpn::http_2());
            }
            Some(WireProtocol::Http3) => {
                req.extensions()
                    .insert(TargetHttpVersion(RamaVersion::HTTP_3));
            }
            None if self.http3.is_forced() => {
                req.extensions()
                    .insert(TargetHttpVersion(RamaVersion::HTTP_3));
            }
            None => {}
        }
    }

    async fn serve_decoded_with_policy(
        &self,
        method: &rama::http::Method,
        url: &str,
        headers: &[(rama::http::HeaderName, rama::http::HeaderValue)],
        body: Option<Bytes>,
        protocol: Option<WireProtocol>,
        timeout: Duration,
    ) -> Result<RamaResponse, WireClientError> {
        let decoded = DecompressionLayer::new()
            .with_insert_accept_encoding_header(false)
            .into_layer(SharedInner(Arc::clone(&self.inner)));
        let try_prefer_h3 = self.http3 == Http3Policy::Prefer
            && protocol.is_none()
            && (url.starts_with("https://") || url.starts_with("HTTPS://"))
            && !matches!(
                self.proxy.as_ref().map(|p| &p.protocol),
                Some(ProxyProtocol::Http {
                    path_template: None,
                    ..
                })
            );

        if try_prefer_h3 {
            let h3_req = self.build_rama_request(
                method,
                url,
                headers,
                body.clone(),
                Some(WireProtocol::Http3),
            )?;
            match tokio::time::timeout(timeout, decoded.serve(h3_req)).await {
                Ok(Ok(resp)) => return Ok(resp.map(RamaBody::new)),
                Ok(Err(err)) => {
                    tracing::debug!(%err, "HTTP/3 Prefer attempt failed; falling back to TCP");
                }
                Err(_) => return Err(WireClientError::Timeout(timeout)),
            }
        }

        let rama_req = self.build_rama_request(method, url, headers, body, protocol)?;
        tokio::time::timeout(timeout, decoded.serve(rama_req))
            .await
            .map_err(|_elapsed| WireClientError::Timeout(timeout))?
            .map(|resp| resp.map(RamaBody::new))
            .map_err(WireClientError::transport)
    }
}

#[derive(Clone)]
struct SharedInner(Arc<BoxService<RamaRequest, RamaResponse, BoxError>>);

impl Service<RamaRequest> for SharedInner {
    type Output = RamaResponse;
    type Error = BoxError;

    async fn serve(&self, req: RamaRequest) -> Result<Self::Output, Self::Error> {
        self.0.serve(req).await
    }
}

fn host_header_for_uri(uri: &rama::net::uri::Uri) -> Option<RamaHeaderValue> {
    let authority = uri.authority()?;
    let raw_host = authority.host().to_str();
    let host = if raw_host.contains(':') && !raw_host.starts_with('[') {
        format!("[{raw_host}]")
    } else {
        raw_host.into_owned()
    };
    let default_port = match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("http") => Some(80_u16),
        Some(s) if s.eq_ignore_ascii_case("https") => Some(443_u16),
        _ => None,
    };
    let rendered = match authority.port_u16() {
        Some(port) if Some(port) != default_port => format!("{host}:{port}"),
        _ => host,
    };
    RamaHeaderValue::from_str(&rendered).ok()
}

fn adapt_request_for_negotiated_version(mut req: RamaRequest) -> RamaRequest {
    if req.version() <= RamaVersion::HTTP_11 {
        req.headers_mut()
            .remove(crate::network::wire::PRIORITY_HEADER);
        ensure_host_first(&mut req);
    } else {
        req.headers_mut().remove(rama::http::header::HOST);
    }
    req
}

fn ensure_host_first(req: &mut RamaRequest) {
    const HOST_HEADER: RamaHeaderName = RamaHeaderName::from_static("Host");
    let existing = req.headers().get(rama::http::header::HOST).cloned();
    let host_val = existing.or_else(|| host_header_for_uri(req.uri()));
    let Some(host_val) = host_val else {
        return;
    };
    let already_first = req
        .headers()
        .ordered_iter()
        .next()
        .is_some_and(|(name, _)| *name == rama::http::header::HOST);
    if already_first {
        return;
    }
    let mut rebuilt = RamaHeaderMap::with_capacity(req.headers().len() + 1);
    rebuilt.append(HOST_HEADER, host_val);
    for (name, value) in req.headers().ordered_iter() {
        if *name != rama::http::header::HOST {
            rebuilt.append(name.clone(), value.clone());
        }
    }
    *req.headers_mut() = rebuilt;
}

fn map_version_back(v: RamaVersion) -> Version {
    match v {
        RamaVersion::HTTP_10 => Version::HTTP_10,
        RamaVersion::HTTP_2 => Version::HTTP_2,
        RamaVersion::HTTP_3 => Version::HTTP_3,
        _ => Version::HTTP_11,
    }
}
