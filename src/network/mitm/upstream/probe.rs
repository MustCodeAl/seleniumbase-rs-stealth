//! Direct HTTPS ALPN probing for unseen origins before sending the first MITM request.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use btls::ssl::{SslConnector, SslMethod, SslVerifyMode};
use btls::x509::X509;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio_btls::SslStream;

use super::super::destination::{self, PublicOnly};
use super::headers::Leg;
use crate::network::capture::h2::site::ALPN_H2;

/// ALPN protocol-list wire bytes offering HTTP/2 then HTTP/1.1 for unseen HTTPS origins.
const PROBE_ALPN_OFFER: &[u8] = b"\x02h2\x08http/1.1";

/// Pre-builds the BoringSSL connector used by direct HTTPS ALPN probes so root DER certificates
/// are parsed once per [`Upstream`](super::Upstream) instead of on every unseen origin.
pub(super) fn build_probe_connector(roots: &[Vec<u8>]) -> Option<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls()).ok()?;
    builder.set_alpn_protos(PROBE_ALPN_OFFER).ok()?;
    builder.set_verify(SslVerifyMode::PEER);
    for der in roots {
        let cert = X509::from_der(der).ok()?;
        builder.cert_store_mut().add_cert(cert).ok()?;
    }
    Some(builder.build())
}

/// Probes an unseen direct HTTPS origin's TLS ALPN to learn `h2` vs `http/1.1` before
/// serializing headers for the first request.
pub(super) async fn probe_https_alpn(
    connector: Option<&SslConnector>,
    origin: &str,
    allow_private: bool,
    resolve: &[(String, SocketAddr)],
    connect_timeout: Duration,
) -> Option<Leg> {
    let (host, port) = parse_https_origin(origin)?;
    if !allow_private && destination::refused_host(host).is_some() {
        return None;
    }
    let addr = resolve_probe_addr(host, port, allow_private, resolve).await?;
    let mut config = connector?.configure().ok()?;
    if host.parse::<IpAddr>().is_ok() {
        config.set_use_server_name_indication(false);
    }
    let ssl = config.into_ssl(host).ok()?;
    tokio::time::timeout(connect_timeout, async move {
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

/// Resolves `(host, port)` under the same destination rules as the main `phantom` client.
async fn resolve_probe_addr(
    host: &str,
    port: u16,
    allow_private: bool,
    resolve: &[(String, SocketAddr)],
) -> Option<SocketAddr> {
    if !allow_private {
        let addrs = match PublicOnly::system(resolve).resolve_host(host).await {
            Ok(addrs) => addrs,
            Err(error) => {
                tracing::debug!(%error, "ALPN probe skipped private or unresolvable host");
                return None;
            }
        };
        let ip = addrs.into_iter().next()?;
        return Some(SocketAddr::new(ip, port));
    }
    if let Some((_, fixed)) = resolve.iter().find(|(name, _)| name == host) {
        return Some(SocketAddr::new(fixed.ip(), port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let mut addrs = tokio::net::lookup_host((host, port)).await.ok()?;
    addrs.next()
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
