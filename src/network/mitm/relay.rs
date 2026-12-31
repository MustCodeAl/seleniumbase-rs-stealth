//! TCP listener, `CONNECT` tunnel negotiation, TLS/plaintext peeking, HTTP/1.1+2+3 forwarding,
//! and WebSocket upgrade relay for [`MitmProxy`](super::MitmProxy).

use std::convert::Infallible;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use rama::error::{BoxError, BoxErrorExt as _, ErrorContext as _};
use rama::extensions::{Extension, ExtensionsRef};
use rama::graceful::{Scope, WeakScope};
use rama::http::core::server::conn::IdleTimeout;
use rama::http::core::server::conn::auto::Builder as AutoConnBuilder;
use rama::http::core::server::conn::http1::Builder as Http1ConnBuilder;
use rama::http::header::CONNECTION;
use rama::http::layer::upgrade::mitm::HttpUpgradeMitmRelayLayer;
use rama::http::layer::upgrade::{UpgradeLayer, UpgradeOutput, UpgradeResponse};
use rama::http::matcher::MethodMatcher;
use rama::http::server::HttpServer;
use rama::http::ws::handshake::matcher::HttpWebSocketRelayServiceRequestMatcher;
use rama::http::{Body, HeaderMap, HeaderValue, Request, Response, StatusCode, StreamingBody as _};
use rama::io::peek::PeekPolicy;
use rama::io::{Io, PrefixedIo};
use rama::layer::{AddInputExtensionLayer, ConsumeErrLayer, MapErr};
use rama::net::uri::Uri;
use rama::service::service_fn;
use rama::tcp::TcpStream;
use rama::tcp::server::TcpListener;
use rama::tls::boring::server::TlsAcceptorLayer;
use rama::tls::server::{
    InputWithClientHello, PeekTlsClientHelloService, TlsClientHelloPrefixedIo,
};
use rama::{Layer as _, Service};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Semaphore;

use super::auth::{
    CLOSE, answer_priming_host, check_request, is_proxy_authorized, verify_proxy_auth,
};
use super::origin::{
    ConnectHeadError, HOST_HEADER, Origin, UpstreamFraming, build_upstream_header_map,
    find_head_end, matches_connect_prefix, parse_connect_head, requests_close,
};
use super::websocket::{
    Ask, BoundedWsRelay, Bounds, announces_body, exceeds, forwarded_response_headers,
    handshake_headers, stopped, switched_to_websocket, switching_protocols,
};
use super::{MitmError, MitmOptions, MitmState, UpstreamState};
use crate::domain::events::{FetchKind, SessionEvent};
use crate::network::convert::tls_client_config;
use crate::network::policy::Http3Policy;
use crate::network::proxy::{ProxyRoute, RedactedUrl};
use crate::network::wire::{WireClient, WireFormat};

const GET_PREFIX: &[u8] = b"GET ";
const OUTER_READ_CHUNK: usize = 4096;

const RESP_200_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESP_400_CLOSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_403_CLOSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_407_KEEP_ALIVE: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"seleniumbase-rs\"\r\n\
Content-Length: 0\r\n\r\n";
const RESP_407_CLOSE: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"seleniumbase-rs\"\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n";
const RESP_431_CLOSE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n";
const RESP_502_CLOSE: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[derive(Debug, Clone, Copy, Extension)]
struct PlaintextTunnel;

fn server_idle_timeout(options: &MitmOptions) -> IdleTimeout {
    IdleTimeout {
        first_request: options.idle_timeout,
        idle: options.idle_timeout,
    }
}

fn configure_http1(builder: &mut Http1ConnBuilder, options: &MitmOptions) {
    builder.set_max_headers(options.max_headers);
    builder.set_max_header_size(options.max_header_bytes);
    builder.set_idle_timeout(server_idle_timeout(options));
}

fn build_auto_http_server(
    weak_scope: WeakScope,
    options: &MitmOptions,
) -> HttpServer<AutoConnBuilder> {
    let mut server = HttpServer::auto(weak_scope);
    configure_http1(server.http1_mut(), options);
    server.h2_mut().set_max_headers(options.max_headers);
    server
        .h2_mut()
        .set_max_header_list_size(u32::try_from(options.max_header_bytes).unwrap_or(u32::MAX));
    server
        .h2_mut()
        .set_idle_timeout(server_idle_timeout(options));
    server
}

/// Spawns the loopback TCP MITM accept loop inside `scope`.
pub(super) fn spawn_tcp_listener(
    scope: &Scope,
    weak_scope: WeakScope,
    tcp_listener: TcpListener,
    state: MitmState,
) {
    scope.spawn_task(async move {
        let slots = Arc::new(Semaphore::new(state.options.max_connections));
        let plain_http =
            build_auto_http_server(weak_scope.clone(), &state.options).service(Arc::new(
                (
                    ConsumeErrLayer::default(),
                    UpgradeLayer::new(
                        weak_scope,
                        MethodMatcher::CONNECT,
                        MapErr::new(service_fn(reply_to_connect), |resp: Box<Response>| *resp),
                    ),
                )
                    .into_layer(service_fn(forward)),
            ));
        let service = service_fn(move |stream: TcpStream| {
            let state = state.clone();
            let slots = Arc::clone(&slots);
            let plain_http = plain_http.clone();
            async move {
                let mut stop = state.stop.clone();
                let permit = tokio::select! {
                    acquired = slots.acquire_owned() => match acquired {
                        Ok(permit) => permit,
                        Err(_closed) => return Ok::<(), Infallible>(()),
                    },
                    () = stopped(&mut stop) => return Ok(()),
                };
                state.counters.connections.fetch_add(1, Ordering::Relaxed);
                stream.extensions().insert(state.clone());
                serve_outer_connection(stream, state, plain_http).await;
                drop(permit);
                Ok(())
            }
        });
        tcp_listener.serve(service).await;
    });
}

/// Handles outer HTTP/1.1 `CONNECT` requests directly so `407 Proxy Authentication Required` keeps
/// the browser socket open for credential retry (avoiding RFC 9931 unconditional close on refused
/// `CONNECT`), while forwarding non-`CONNECT` requests verbatim into `plain_http`.
async fn serve_outer_connection<S>(mut stream: TcpStream, state: MitmState, plain_http: S)
where
    S: Service<PrefixedIo<Cursor<Bytes>, TcpStream>, Output = (), Error = BoxError>,
{
    let mut buf = BytesMut::new();
    let mut scratch = [0_u8; OUTER_READ_CHUNK];
    let mut stop = state.stop.clone();
    let max_head = state.options.max_header_bytes;

    loop {
        let head_end = loop {
            if let Some(end) = find_head_end(&buf) {
                if end > max_head {
                    write_and_close(&mut stream, RESP_431_CLOSE).await;
                    return;
                }
                break end;
            }
            if buf.len() > max_head {
                write_and_close(&mut stream, RESP_431_CLOSE).await;
                return;
            }
            if !buf.is_empty() && !matches_connect_prefix(&buf) {
                serve_plain_http(plain_http, buf.freeze(), stream).await;
                return;
            }
            let read = tokio::select! {
                res = tokio::time::timeout(
                    state.options.idle_timeout,
                    stream.read(&mut scratch),
                ) => match res {
                    Ok(Ok(0) | Err(_)) | Err(_) => return,
                    Ok(Ok(count)) => count,
                },
                () = stopped(&mut stop) => return,
            };
            buf.extend_from_slice(&scratch[..read]);
        };

        if !matches_connect_prefix(&buf) {
            serve_plain_http(plain_http, buf.freeze(), stream).await;
            return;
        }

        let raw_head = buf.split_to(head_end).freeze();
        match handle_connect_head(&raw_head, &state) {
            ConnectOutcome::Accept(origin) => {
                if write_flush(&mut stream, RESP_200_ESTABLISHED)
                    .await
                    .is_err()
                {
                    return;
                }
                let tunnel_io = PrefixedIo::new(Cursor::new(buf.freeze()), stream);
                if let Err(err) = serve_tunnel(tunnel_io, origin, state).await {
                    tracing::debug!(%err, "MITM tunnel ended");
                }
                return;
            }
            ConnectOutcome::RetryAuth => {
                if write_flush(&mut stream, RESP_407_KEEP_ALIVE).await.is_err() {
                    return;
                }
            }
            ConnectOutcome::Close(response) => {
                write_and_close(&mut stream, response).await;
                return;
            }
        }
    }
}

async fn serve_plain_http<S>(plain_http: S, prefix: Bytes, stream: TcpStream)
where
    S: Service<PrefixedIo<Cursor<Bytes>, TcpStream>, Output = (), Error = BoxError>,
{
    let prefixed = PrefixedIo::new(Cursor::new(prefix), stream);
    if let Err(err) = plain_http.serve(prefixed).await {
        tracing::debug!(%err, "plain HTTP proxy connection ended");
    }
}

enum ConnectOutcome {
    Accept(Origin),
    RetryAuth,
    Close(&'static [u8]),
}

fn handle_connect_head(raw_head: &Bytes, state: &MitmState) -> ConnectOutcome {
    let parsed = match parse_connect_head(raw_head, state.options.max_headers) {
        Ok(head) => head,
        Err(ConnectHeadError::TooManyHeaders) => return ConnectOutcome::Close(RESP_431_CLOSE),
        Err(ConnectHeadError::BadSyntax) => return ConnectOutcome::Close(RESP_400_CLOSE),
    };

    if !is_proxy_authorized(&parsed.headers, state) {
        state.counters.unauthorized.fetch_add(1, Ordering::Relaxed);
        let keep_alive = parsed.is_http11
            && !requests_close(&parsed.headers)
            && !announces_body(&parsed.headers);
        return if keep_alive {
            ConnectOutcome::RetryAuth
        } else {
            ConnectOutcome::Close(RESP_407_CLOSE)
        };
    }

    let (origin, _host) = match Origin::from_connect_target(&parsed.target) {
        Ok(parsed_origin) => parsed_origin,
        Err(err) => {
            state.counters.refused.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%err, "CONNECT target refused");
            return ConnectOutcome::Close(RESP_502_CLOSE);
        }
    };
    if let Err(err) = origin.check_destination(&state.options) {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%err, "CONNECT destination refused");
        return ConnectOutcome::Close(RESP_403_CLOSE);
    }
    ConnectOutcome::Accept(origin)
}

async fn write_flush(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

async fn write_and_close(stream: &mut TcpStream, bytes: &[u8]) {
    if let Err(err) = write_flush(stream, bytes).await {
        tracing::debug!(%err, "failed to write outer MITM response");
    }
    if let Err(err) = stream.shutdown().await {
        tracing::debug!(%err, "failed to shut down outer MITM socket");
    }
}

/// Builds the main upstream [`WireClient`] plus its companion HTTP/1.1 WebSocket client.
pub(super) fn build_upstream_state(
    profile: WireFormat,
    egress: Option<ProxyRoute>,
    options: &MitmOptions,
) -> Result<UpstreamState, MitmError> {
    let client = build_wire_client(&profile, egress.as_ref(), options, None, options.http3)?;
    let websocket_client = profile
        .websocket_tls_spec()
        .map(|ws_spec| {
            let ws_tls = tls_client_config(&ws_spec).map_err(MitmError::upstream)?;
            build_wire_client(
                &profile,
                egress.as_ref(),
                options,
                Some(ws_tls),
                Http3Policy::Disabled,
            )
        })
        .transpose()?;
    Ok(UpstreamState {
        profile,
        egress,
        client,
        websocket_client,
    })
}

pub(super) fn build_wire_client(
    profile: &WireFormat,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
    tls_override: Option<rama::tls::client::TlsClientConfig>,
    http3: Http3Policy,
) -> Result<WireClient, MitmError> {
    let mut builder = profile
        .client_builder()
        .map_err(MitmError::upstream)?
        .connect_timeout(options.connect_timeout)
        .timeout(options.read_timeout)
        .network_access(options.network_access.clone())
        .http3(http3);
    if let Some(tls_cfg) = tls_override {
        builder = builder.with_tls_override(tls_cfg);
    }
    if let Some(route) = egress {
        builder = builder.proxy(route).map_err(MitmError::upstream)?;
    }
    for der in &options.upstream_roots {
        builder = builder.add_root_cert_der(der.clone());
    }
    for (host, addr) in &options.resolve {
        builder = builder.resolve(host.clone(), *addr);
    }
    builder.build().map_err(MitmError::upstream)
}

async fn reply_to_connect(req: Request) -> Result<UpgradeOutput<Request, Response>, Box<Response>> {
    let Some(state) = req.extensions().get_ref::<MitmState>().cloned() else {
        return Err(Box::new(empty_status(StatusCode::INTERNAL_SERVER_ERROR)));
    };
    verify_proxy_auth(&req, &state)?;

    let (origin, _host) = match Origin::from_connect(req.uri()) {
        Ok(parsed) => parsed,
        Err(err) => {
            state.counters.refused.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%err, "CONNECT target refused");
            return Err(Box::new(closed_empty_status(StatusCode::BAD_GATEWAY)));
        }
    };
    if let Err(err) = origin.check_destination(&state.options) {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%err, "CONNECT destination refused");
        return Err(Box::new(closed_empty_status(StatusCode::FORBIDDEN)));
    }
    Ok(UpgradeResponse::new(req, Response::new(Body::empty()))
        .with_handler(move |upgraded| Box::pin(serve_tunnel(upgraded, origin, state))))
}

#[derive(Clone)]
struct TunnelTlsService {
    origin: Origin,
    state: MitmState,
}

impl<I> Service<InputWithClientHello<TlsClientHelloPrefixedIo<I>>> for TunnelTlsService
where
    I: Io + ExtensionsRef + Unpin + Send + 'static,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(
        &self,
        input: InputWithClientHello<TlsClientHelloPrefixedIo<I>>,
    ) -> Result<Self::Output, Self::Error> {
        if let Some(sni) = input.client_hello.ext_server_domain()
            && !self.origin.matches_sni(sni.as_str())
        {
            self.state.counters.refused.fetch_add(1, Ordering::Relaxed);
            return Err(BoxError::from_static_str(
                "TLS ClientHello SNI does not match CONNECT host",
            ));
        }
        self.state.counters.tunnels.fetch_add(1, Ordering::Relaxed);
        let inner_http = build_auto_http_server(self.state.scope.clone(), &self.state.options)
            .service(
                (
                    AddInputExtensionLayer::new(self.state.clone()),
                    AddInputExtensionLayer::new(self.origin.clone()),
                )
                    .into_layer(service_fn(forward)),
            );
        TlsAcceptorLayer::new(self.state.mitm_tls.clone())
            .into_layer(inner_http)
            .serve(input.input)
            .await
    }
}

#[derive(Clone)]
struct TunnelPlaintextWsService {
    origin: Origin,
    state: MitmState,
}

impl<I> Service<TlsClientHelloPrefixedIo<I>> for TunnelPlaintextWsService
where
    I: Io + ExtensionsRef + Unpin + Send + 'static,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(
        &self,
        mut io: TlsClientHelloPrefixedIo<I>,
    ) -> Result<Self::Output, Self::Error> {
        // Non-TLS tunnel bytes must begin with an HTTP `GET ` WebSocket opening handshake;
        // any other protocol or method (e.g. SSH, plain POST) is refused silently without reply.
        let mut prefix = [0_u8; GET_PREFIX.len()];
        let mut seen = 0;
        let mut stop = self.state.stop.clone();
        while seen < prefix.len() {
            let read = tokio::select! {
                res = tokio::time::timeout(
                    self.state.options.idle_timeout,
                    io.read(&mut prefix[seen..]),
                ) => match res {
                    Ok(Ok(0)) => break,
                    Ok(Ok(count)) => count,
                    Ok(Err(_)) | Err(_) => return Ok(()),
                },
                () = stopped(&mut stop) => return Ok(()),
            };
            seen += read;
            if !GET_PREFIX.starts_with(&prefix[..seen]) {
                break;
            }
        }
        if seen == 0 {
            return Ok(());
        }
        if seen < prefix.len() || prefix != GET_PREFIX {
            self.state.counters.refused.fetch_add(1, Ordering::Relaxed);
            if let Err(err) = io.shutdown().await {
                tracing::debug!(%err, "failed to close refused non-TLS tunnel");
            }
            return Ok(());
        }

        let replayed = PrefixedIo::new(Cursor::new(prefix), io);
        let mut server = HttpServer::new_http1(self.state.scope.clone());
        configure_http1(server.http1_mut(), &self.state.options);
        let inner_http = server.service(
            (
                AddInputExtensionLayer::new(self.state.clone()),
                AddInputExtensionLayer::new(self.origin.clone()),
                AddInputExtensionLayer::new(PlaintextTunnel),
            )
                .into_layer(service_fn(forward)),
        );
        inner_http.serve(replayed).await
    }
}

async fn serve_tunnel<I>(io: I, origin: Origin, state: MitmState) -> Result<(), BoxError>
where
    I: Io + ExtensionsRef + Unpin + Send + 'static,
{
    let tls_service = TunnelTlsService {
        origin: origin.clone(),
        state: state.clone(),
    };
    let ws_service = TunnelPlaintextWsService {
        origin: origin.without_tls(),
        state,
    };

    PeekTlsClientHelloService::new(tls_service)
        .with_peek_policy(PeekPolicy::FAIL_CLOSED)
        .with_fallback(ws_service)
        .serve(io)
        .await
        .context("MITM tunnel failed")
}

async fn forward(req: Request) -> Result<Response, Infallible> {
    let Some(state) = req.extensions().get_ref::<MitmState>().cloned() else {
        return Ok(empty_status(StatusCode::INTERNAL_SERVER_ERROR));
    };
    let is_plaintext_tunnel = req.extensions().get_ref::<PlaintextTunnel>().is_some();
    let refuse = |status: StatusCode| -> Response {
        if is_plaintext_tunnel {
            closed_empty_status(status)
        } else {
            empty_status(status)
        }
    };

    let (origin, in_tunnel) = if let Some(origin) = req.extensions().get_ref::<Origin>().cloned() {
        (origin, true)
    } else {
        if let Err(resp) = verify_proxy_auth(&req, &state) {
            return Ok(*resp);
        }
        let Ok(origin) = Origin::from_absolute(req.uri()) else {
            state.counters.refused.fetch_add(1, Ordering::Relaxed);
            return Ok(empty_status(StatusCode::BAD_GATEWAY));
        };
        if origin.check_destination(&state.options).is_err() {
            state.counters.refused.fetch_add(1, Ordering::Relaxed);
            return Ok(empty_status(StatusCode::FORBIDDEN));
        }
        (origin, false)
    };

    if origin.is_priming_host() {
        return Ok(answer_priming_host(&state, &req));
    }

    let ask = match super::websocket::ask(req.method(), req.version(), req.headers()) {
        Ok(ask) => ask,
        Err((status, _err)) => {
            state.counters.refused.fetch_add(1, Ordering::Relaxed);
            return Ok(refuse(status));
        }
    };

    if (is_plaintext_tunnel && ask == Ask::Plain) || (!in_tunnel && ask == Ask::WebSocket) {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        return Ok(refuse(StatusCode::BAD_GATEWAY));
    }

    let upstream = state.upstream.load();
    if let Err((status, _err)) =
        check_request(&state, &origin, req.headers(), upstream.profile.major())
    {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        return Ok(refuse(status));
    }

    let path = req.uri().request_target();
    let url = origin.url(path.as_ref());

    match ask {
        Ask::WebSocket => Ok(forward_websocket(&state, &upstream, &origin, url, req).await),
        Ask::Plain => Ok(forward_http(&state, &upstream, &origin, url, req).await),
    }
}

#[derive(Clone)]
struct WireHttp1Service(WireClient);

impl Service<Request> for WireHttp1Service {
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        self.0.serve_raw_http1(req).await
    }
}

async fn forward_websocket(
    state: &MitmState,
    upstream: &UpstreamState,
    origin: &Origin,
    url: String,
    mut req: Request,
) -> Response {
    let started = Instant::now();
    let redacted = RedactedUrl::new(&url);
    let Some(ws_client) = upstream.websocket_client.clone() else {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        return empty_status(StatusCode::BAD_GATEWAY);
    };
    let Ok(target_uri) = url.parse::<Uri>() else {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        return empty_status(StatusCode::BAD_REQUEST);
    };

    let kept = handshake_headers(req.headers());
    let mut ws_headers = HeaderMap::with_capacity(kept.len() + 1);
    if let Some(host) = origin.host_header_value() {
        ws_headers.append(HOST_HEADER.clone(), host);
    }
    for (name, value) in kept {
        ws_headers.append(name, value);
    }
    *req.uri_mut() = target_uri;
    *req.headers_mut() = ws_headers;

    let bounds = Bounds {
        idle: state.options.websocket_idle_timeout,
        max_bytes: state.options.max_websocket_bytes,
    };
    let relay = BoundedWsRelay::new(bounds, state.stop.clone());
    let svc = HttpUpgradeMitmRelayLayer::new(
        state.scope.clone(),
        HttpWebSocketRelayServiceRequestMatcher::new(relay),
    )
    .into_layer(WireHttp1Service(ws_client));

    match svc.serve(req).await {
        Ok(resp) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => {
            let elapsed_ms = elapsed_millis(started);
            if !switched_to_websocket(resp.headers()) {
                state
                    .counters
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                emit_request_event(state, redacted, StatusCode::BAD_GATEWAY, elapsed_ms);
                return empty_status(StatusCode::BAD_GATEWAY);
            }
            state.counters.forwarded.fetch_add(1, Ordering::Relaxed);
            state.counters.websockets.fetch_add(1, Ordering::Relaxed);
            emit_request_event(state, redacted, StatusCode::SWITCHING_PROTOCOLS, elapsed_ms);
            let sanitized = switching_protocols(resp.headers());
            sanitized.extensions().extend(resp.extensions());
            sanitized
        }
        Ok(mut resp) => {
            let elapsed_ms = elapsed_millis(started);
            state.counters.forwarded.fetch_add(1, Ordering::Relaxed);
            emit_request_event(state, redacted, resp.status(), elapsed_ms);
            *resp.headers_mut() = forwarded_response_headers(resp.headers());
            resp
        }
        Err(err) => {
            let elapsed_ms = elapsed_millis(started);
            state
                .counters
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            emit_request_event(state, redacted, StatusCode::BAD_GATEWAY, elapsed_ms);
            tracing::debug!(%err, "WebSocket upstream handshake failed");
            empty_status(StatusCode::BAD_GATEWAY)
        }
    }
}

async fn forward_http(
    state: &MitmState,
    upstream: &UpstreamState,
    origin: &Origin,
    url: String,
    req: Request,
) -> Response {
    let started = Instant::now();
    let redacted = RedactedUrl::new(&url);
    let Ok(target_uri) = url.parse::<Uri>() else {
        state.counters.refused.fetch_add(1, Ordering::Relaxed);
        return empty_status(StatusCode::BAD_REQUEST);
    };

    let limit = state.options.max_body_bytes;
    let framing = if origin.is_https() {
        UpstreamFraming::Negotiated
    } else {
        UpstreamFraming::Http1
    };
    let upstream_headers =
        build_upstream_header_map(req.headers(), origin, &upstream.profile, framing);

    let (parts, req_body) = req.into_parts();
    let outbound_body = if req_body.is_end_stream() {
        Body::empty()
    } else {
        req_body.limited(limit)
    };
    let mut outbound = Request::new(outbound_body);
    *outbound.method_mut() = parts.method;
    *outbound.uri_mut() = target_uri;
    *outbound.headers_mut() = upstream_headers;

    match upstream.client.send_streaming(outbound, None, None).await {
        Ok(upstream_resp) => {
            let elapsed_ms = elapsed_millis(started);
            if exceeds(upstream_resp.headers(), limit) {
                state
                    .counters
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                emit_request_event(state, redacted, StatusCode::BAD_GATEWAY, elapsed_ms);
                return empty_status(StatusCode::BAD_GATEWAY);
            }
            let status = upstream_resp.status();
            state.counters.forwarded.fetch_add(1, Ordering::Relaxed);
            emit_request_event(state, redacted, status, elapsed_ms);
            let kept = forwarded_response_headers(upstream_resp.headers());
            let upstream_body = upstream_resp.into_body();
            let resp_body = if upstream_body.is_end_stream() {
                Body::empty()
            } else {
                upstream_body.limited(limit)
            };
            let mut resp = Response::new(resp_body);
            *resp.status_mut() = status;
            *resp.headers_mut() = kept;
            resp
        }
        Err(err) => {
            let elapsed_ms = elapsed_millis(started);
            state
                .counters
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(%err, url = %redacted, "upstream HTTP request failed");
            emit_request_event(state, redacted, StatusCode::BAD_GATEWAY, elapsed_ms);
            empty_status(StatusCode::BAD_GATEWAY)
        }
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn emit_request_event(state: &MitmState, url: RedactedUrl, status: StatusCode, elapsed_ms: u64) {
    state.sink.emit(&SessionEvent::Request {
        url,
        fetch_kind: FetchKind::Browser,
        status: status.as_u16(),
        elapsed_ms,
    });
}

fn empty_status(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp
}

fn closed_empty_status(status: StatusCode) -> Response {
    let mut resp = empty_status(status);
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static(CLOSE));
    resp
}
