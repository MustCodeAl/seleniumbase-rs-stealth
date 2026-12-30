//! The upstream client behind the proxy, replaced whole when the egress or the profile changes.
//!
//! It is the impersonating `phantom::Client` of `wire` with what a proxy needs on top: no
//! redirects (the browser follows them), no decompression (`Content-Encoding` passes through),
//! no default template headers (the browser's own go out), verification always on, and bounded
//! connect and read phases. Beside it, a dedicated `phantom_net::http1::Http1TlsConnector` sends
//! the measured WebSocket `ClientHello` (HTTP/1.1 only) for raw WebSocket handshakes, with the
//! same egress, resolver, roots and timeouts.

mod builder;
mod headers;
mod probe;
mod websocket;

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use btls::ssl::SslConnector;
#[cfg(feature = "http3")]
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Response, Uri, Version};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use phantom::{Client, ContentDecoding, HttpProtocol, RequestHeader};
use phantom_net::http1::Http1UpgradeOutcome;
use phantom_net::request::OriginForm;

#[cfg(test)]
pub(super) use builder::egress_proxy;
use builder::{build_client, failure_kind};
use headers::{HOST_SPELLING, Leg, OriginLegCache, format_wire_headers, spelling_of};
use probe::{build_probe_connector, probe_https_alpn};
pub(super) use websocket::Handshake;
#[cfg(test)]
pub(super) use websocket::websocket_spec;
use websocket::{
    WebsocketConnector, WebsocketTarget, build_websocket_connector, upgrade_websocket_route,
    ws_failure_kind,
};

use super::body::{Capped, ProxyBody, StreamBodyError};
#[cfg(feature = "http3")]
use super::upstream_http3::{
    Http3AttemptError, Http3Upstream, build_http3_upstream, collect_capped_body, now_secs,
    record_mitm_alt_svc, send_http3_attempt,
};
use super::{MitmError, MitmOptions};
#[cfg(feature = "http3")]
use crate::network::http3::{Http3Mode, alt_svc::Http3Target};
use crate::network::proxy::route::{ProxyKey, ProxyRoute};
use crate::network::wire::WireFormat;
use crate::sync::{locked, read_locked, write_locked};

/// How many origins are remembered in the protocol cache before evicting the oldest entry.
const MITM_MAX_REMEMBERED_ORIGINS: usize = 1024;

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
    client: Client,
    /// The connector for WebSocket handshakes, `None` when no WebSocket hello is measured for the
    /// profile's browser.
    websocket: Option<WebsocketConnector>,
    /// Optional in-process HTTP/3 upstream leg (`Http3Pool` + `Alt-Svc` cache).
    #[cfg(feature = "http3")]
    http3: Option<Http3Upstream>,
    /// The profile whose TLS, HTTP/2 and spelling the client sends.
    profile: WireFormat,
    /// The egress, `None` for a direct connection.
    egress: Option<ProxyRoute>,
    /// Measured spelling of header names, for HTTP/1.1 upstreams.
    spelling: HashMap<HeaderName, String>,
    /// Negotiated wire leg remembered per origin so neither `priority` nor casing leaks.
    origin_legs: Mutex<OriginLegCache>,
    /// Pre-built BoringSSL connector for ALPN probing with upstream roots already loaded.
    probe_connector: Option<SslConnector>,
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
        let client = build_client(&profile, egress.as_ref(), options)?;
        let websocket = websocket::websocket_spec(&profile)
            .map(|spec| build_websocket_connector(&spec, egress.as_ref(), options))
            .transpose()?;
        let spelling = spelling_of(&profile);
        let probe_connector = build_probe_connector(&options.upstream_roots);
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
            probe_connector,
            resolve: options.resolve.clone(),
            allow_private_destinations: options.allow_private_destinations,
            connect_timeout: options.connect_timeout,
        })
    }

    /// Where the active client profile was measured from.
    pub(super) fn profile_source(&self) -> &str {
        self.profile.source()
    }

    /// The browser major version the profile was measured as.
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
        let ws = self
            .websocket
            .as_ref()
            .ok_or("no WebSocket ClientHello is measured for this profile")?;
        let uri: Uri = url
            .parse()
            .map_err(|_err| "the WebSocket URL is not a valid URI")?;
        let is_tls = matches!(uri.scheme_str(), Some("https" | "wss"));
        let default_port: u16 = if is_tls { 443 } else { 80 };
        let raw_host = uri.host().ok_or("the WebSocket URL has no host")?;
        let bare_host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);
        let port = uri.port_u16().unwrap_or(default_port);
        let host_header = if uri.port_u16().is_some() && port != default_port {
            format!("{raw_host}:{port}")
        } else {
            raw_host.to_owned()
        };
        let target =
            OriginForm::from_uri(&uri).map_err(|_err| "the WebSocket request target is invalid")?;

        let mut wire = Vec::with_capacity(headers.len() + 1);
        wire.push(RequestHeader::new(HOST_SPELLING, host_header));
        wire.extend(format_wire_headers(
            &self.profile,
            &self.spelling,
            headers,
            Leg::WebSocket,
        ));

        let authority = format!("{raw_host}:{port}");
        let req = WebsocketTarget {
            host: bare_host,
            port,
            authority: &authority,
            is_tls,
            target,
        };
        let outcome = tokio::time::timeout(
            ws.timeout,
            upgrade_websocket_route(ws, self.egress.as_ref(), req, wire),
        )
        .await
        .map_err(|_elapsed| "the upstream timed out")?
        .map_err(|error| ws_failure_kind(&error))?;

        match outcome {
            Http1UpgradeOutcome::Upgraded(response) => {
                let (parts, stream) = response.into_parts();
                Ok(Handshake::Switched {
                    headers: parts.headers,
                    stream: Box::new(stream),
                })
            }
            Http1UpgradeOutcome::Rejected(response) => Ok(Handshake::Answered(
                response.map(|body| Capped::new(body, max_body).boxed_unsync()),
            )),
            _ => Err("the upstream returned an unexpected WebSocket upgrade outcome"),
        }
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

        let (leg, exact_protocol) = self.resolve_leg(&outbound.origin, &outbound.url).await;
        let headers = format_wire_headers(&self.profile, &self.spelling, outbound.headers, leg);
        let builder = match exact_protocol {
            Some(protocol) => {
                self.client
                    .request_with_protocol(protocol, outbound.method, &outbound.url)
            }
            None => self.client.request(outbound.method, &outbound.url),
        };
        let mut request = builder
            .map_err(|error| failure_kind(&error))?
            .without_template()
            .content_decoding(ContentDecoding::none())
            .headers(headers);
        #[cfg(feature = "http3")]
        if let Some(bytes) = buffered_body {
            request = request.body(bytes);
        } else if let Some(body) = outbound.body {
            request = request.streaming_body(body.map_err(StreamBodyError));
        }
        #[cfg(not(feature = "http3"))]
        if let Some(body) = outbound.body {
            request = request.streaming_body(body.map_err(StreamBodyError));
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
        Ok(response.map(|body| Capped::new(body, max_body).boxed_unsync()))
    }

    /// Determines the wire leg and optional exact [`HttpProtocol`] for `origin` before preparing
    /// headers so unseen HTTP/1.1 origins never receive an HTTP/2 `priority` header on their first
    /// request, while negotiated egress origins use lowercase names safely across H1/H2.
    async fn resolve_leg(&self, origin: &str, url: &str) -> (Leg, Option<HttpProtocol>) {
        if !url.starts_with("https://") {
            return (Leg::Http1, Some(HttpProtocol::Http1));
        }
        if let Some(leg) = locked(&self.origin_legs).get(origin) {
            let exact = match leg {
                Leg::Http2 => Some(HttpProtocol::Http2),
                Leg::Http1 | Leg::WebSocket => Some(HttpProtocol::Http1),
            };
            return (leg, exact);
        }
        if self.egress.is_some() {
            // Avoid opening an extra tunnel through the egress proxy; negotiate H1/H2 on the
            // first request (with lowercase header names so H2 validation accepts them) and let
            // `remember` lock in the real protocol for subsequent requests.
            return (Leg::Http2, None);
        }
        let Some(leg) = probe_https_alpn(
            self.probe_connector.as_ref(),
            origin,
            self.allow_private_destinations,
            &self.resolve,
            self.connect_timeout,
        )
        .await
        else {
            return (Leg::Http1, Some(HttpProtocol::Http1));
        };
        self.cache_leg(origin.to_owned(), leg);
        let exact = match leg {
            Leg::Http2 => Some(HttpProtocol::Http2),
            Leg::Http1 | Leg::WebSocket => Some(HttpProtocol::Http1),
        };
        (leg, exact)
    }

    /// Stores the negotiated `leg` for `origin`, bounded by `MITM_MAX_REMEMBERED_ORIGINS`.
    fn cache_leg(&self, origin: String, leg: Leg) {
        locked(&self.origin_legs).insert(origin, leg, MITM_MAX_REMEMBERED_ORIGINS);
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
