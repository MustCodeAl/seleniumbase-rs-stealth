//! Dedicated HTTP/1.1 TLS connector and upgrade routing for raw WebSocket handshakes.

use std::time::Duration;

use http::{HeaderMap, Response};
use phantom::{DestinationPolicy, RequestHeader};
use phantom_net::host_resolver::HostResolver;
use phantom_net::http1::{Http1TlsConnector, Http1TlsError, Http1UpgradeOutcome};
use phantom_net::proxy::{
    HttpBasicCredentials, HttpConnectHeader, HttpProxyAuthentication, HttpsProxyConnector,
    Socks4UserId, Socks5Auth,
};
use phantom_net::request::OriginForm;
use phantom_net::route::{
    DirectTlsSetup, Endpoint, Http1Route, Http1Target, HttpConnectRoute, OriginRoute,
    ProxyTransport, Socks4Target, Socks5Target, TcpRoute,
};

use super::super::body::{ProxyBody, RelayIo};
use super::super::destination::{self, PublicOnly};
use super::super::{MitmError, MitmOptions};
use crate::network::convert;
use crate::network::proxy::route::ProxyRoute;
use crate::network::spec::measurement;
use crate::network::spec::tls_spec::TlsSpec;
use crate::network::wire::{WireFormat, WireFormatError};

/// Dedicated HTTP/1.1 TLS connector for raw WebSocket `101 Switching Protocols` handshakes.
pub(super) struct WebsocketConnector {
    pub(super) connector: Http1TlsConnector,
    pub(super) https_proxy: Option<HttpsProxyConnector>,
    pub(super) timeout: Duration,
}

/// What the upstream did with a WebSocket handshake.
pub(in crate::network::mitm) enum Handshake {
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

/// Parsed destination parameters for a raw HTTP/1.1 WebSocket upgrade.
pub(super) struct WebsocketTarget<'a> {
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) authority: &'a str,
    pub(super) is_tls: bool,
    pub(super) target: OriginForm,
}

/// Parses optional HTTP Basic proxy credentials for an HTTP(S) CONNECT tunnel.
fn http_basic_creds(
    creds: Option<(&str, &str)>,
) -> Result<Option<HttpBasicCredentials>, Http1TlsError> {
    creds
        .map(|(user, pass)| HttpBasicCredentials::new(user, pass).map_err(Http1TlsError::Proxy))
        .transpose()
}

/// Maps an egress [`ProxyRoute`] to its [`TcpRoute`] for a WebSocket upgrade.
fn proxy_tcp_route<'a>(
    ws: &'a WebsocketConnector,
    route: &'a ProxyRoute,
    host: &'a str,
    port: u16,
    authority: &'a str,
    connect_headers: &'a [HttpConnectHeader],
    basic_creds: Option<&'a HttpBasicCredentials>,
) -> Result<TcpRoute<'a>, Http1TlsError> {
    let (scheme, proxy_host, proxy_port, creds) = route.client_proxy_parts();
    let proxy_endpoint = Endpoint {
        host: proxy_host,
        port: proxy_port,
    };
    match scheme {
        "http" => Ok(TcpRoute::HttpConnect(HttpConnectRoute {
            proxy: ProxyTransport::Tcp(proxy_endpoint),
            authority,
            headers: connect_headers,
            credentials: basic_creds.map(HttpProxyAuthentication::Basic),
            speculative_tls: false,
        })),
        "https" => {
            let https_connector = ws.https_proxy.as_ref().ok_or_else(|| {
                Http1TlsError::Connect(std::io::Error::other(
                    "missing HTTPS proxy connector for WebSocket tunnel",
                ))
            })?;
            Ok(TcpRoute::HttpConnect(HttpConnectRoute {
                proxy: ProxyTransport::Tls {
                    endpoint: proxy_endpoint,
                    server_name: proxy_host,
                    connector: https_connector,
                },
                authority,
                headers: connect_headers,
                credentials: basic_creds.map(HttpProxyAuthentication::Basic),
                speculative_tls: false,
            }))
        }
        "socks5" | "socks5h" => {
            let auth = match creds {
                Some((username, password)) => Socks5Auth::UsernamePassword { username, password },
                None => Socks5Auth::None,
            };
            Ok(TcpRoute::Socks5 {
                proxy: proxy_endpoint,
                target: Socks5Target::RemoteDns(Endpoint { host, port }),
                auth,
            })
        }
        "socks4" | "socks4a" => {
            let user_id = match creds {
                Some((user, _)) => Socks4UserId::new(user).map_err(Http1TlsError::Socks4Proxy)?,
                None => Socks4UserId::new("").map_err(Http1TlsError::Socks4Proxy)?,
            };
            Ok(TcpRoute::Socks4 {
                proxy: proxy_endpoint,
                target: Socks4Target::RemoteDns(Endpoint { host, port }),
                user_id,
            })
        }
        _ => Err(Http1TlsError::Connect(std::io::Error::other(
            "unsupported egress proxy scheme for WebSocket",
        ))),
    }
}

/// Runs a raw HTTP/1.1 WebSocket upgrade over direct TCP/TLS, HTTP(S) CONNECT, SOCKS4, or SOCKS5.
pub(super) async fn upgrade_websocket_route(
    ws: &WebsocketConnector,
    egress: Option<&ProxyRoute>,
    req: WebsocketTarget<'_>,
    headers: Vec<RequestHeader>,
) -> Result<Http1UpgradeOutcome, Http1TlsError> {
    let WebsocketTarget {
        host,
        port,
        authority,
        is_tls,
        target,
    } = req;
    let basic_creds = match egress {
        Some(route) => {
            let (scheme, _, _, creds) = route.client_proxy_parts();
            if matches!(scheme, "http" | "https") {
                http_basic_creds(creds)?
            } else {
                None
            }
        }
        None => None,
    };
    let mut connect_headers = vec![HttpConnectHeader::authority("Host")];
    if basic_creds.is_some() {
        connect_headers.push(HttpConnectHeader::proxy_authorization(
            "Proxy-Authorization",
        ));
    }
    let tcp = match egress {
        None => TcpRoute::Direct(Endpoint { host, port }),
        Some(route) => proxy_tcp_route(
            ws,
            route,
            host,
            port,
            authority,
            &connect_headers,
            basic_creds.as_ref(),
        )?,
    };
    let origin_route = if is_tls {
        OriginRoute::Tls {
            tcp,
            server_name: host,
            setup: DirectTlsSetup::Default,
        }
    } else {
        OriginRoute::Plaintext { tcp, family: None }
    };
    ws.connector
        .upgrade(
            Http1Route::Origin(origin_route),
            Http1Target::Origin(target),
            headers,
        )
        .await
}

/// The measured WebSocket hello of the profile's browser and system, without the known gaps,
/// when one is measured for the profile's major version.
pub(in crate::network::mitm) fn websocket_spec(profile: &WireFormat) -> Option<TlsSpec> {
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

/// Builds the dedicated HTTP/1.1 TLS connector for WebSocket handshakes.
pub(super) fn build_websocket_connector(
    spec: &TlsSpec,
    egress: Option<&ProxyRoute>,
    options: &MitmOptions,
) -> Result<WebsocketConnector, MitmError> {
    let mut tls = convert::tls_settings(spec).map_err(WireFormatError::from)?;
    tls.alpn_protocols = vec![Box::from(&b"http/1.1"[..])];
    let roots: Vec<&[u8]> = options.upstream_roots.iter().map(Vec::as_slice).collect();
    let mut connector = Http1TlsConnector::new_with_additional_roots(&tls, roots.iter().copied())
        .map_err(|_err| {
        MitmError::InvalidOptions("an upstream root is not a DER certificate")
    })?;
    let guarded = egress.is_none() && !options.allow_private_destinations;
    let mut host_resolver = HostResolver::new();
    if guarded {
        host_resolver = host_resolver
            .with_resolver(PublicOnly::system(&options.resolve).into_address_resolver())
            .with_destination_policy(DestinationPolicy::from_fn(|addr| {
                !destination::is_internal(addr.ip())
            }));
    } else {
        for (host, addr) in &options.resolve {
            host_resolver = host_resolver.with_override(host.as_str(), [addr.ip()]);
        }
    }
    connector = connector.with_host_resolver(host_resolver.clone());

    let https_proxy = if egress.is_some_and(|route| route.client_proxy_parts().0 == "https") {
        let proxy_conn =
            HttpsProxyConnector::new_with_additional_roots(&tls, roots.iter().copied())
                .map_err(|_err| MitmError::Egress("HTTPS egress proxy TLS setup failed"))?
                .with_host_resolver(host_resolver);
        Some(proxy_conn)
    } else {
        None
    };

    Ok(WebsocketConnector {
        connector,
        https_proxy,
        timeout: options.connect_timeout.saturating_add(options.read_timeout),
    })
}

/// What failed on a raw HTTP/1.1 WebSocket upgrade, in words.
pub(super) fn ws_failure_kind(error: &Http1TlsError) -> &'static str {
    if destination::is_internal_destination(error) {
        return "the destination is a local, private or reserved address";
    }
    match error {
        Http1TlsError::Proxy(_)
        | Http1TlsError::Socks4Proxy(_)
        | Http1TlsError::Socks5Proxy(_)
        | Http1TlsError::ForwardProxyConnect(_) => "the egress proxy refused the tunnel",
        Http1TlsError::Tls(_) | Http1TlsError::UnsupportedAlpn { .. } => {
            "TLS with the upstream failed (certificate verification included)"
        }
        Http1TlsError::Connect(_) => "the upstream connection failed",
        _ => "the upstream request failed",
    }
}
