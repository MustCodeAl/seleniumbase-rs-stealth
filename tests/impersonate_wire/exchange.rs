//! One request from a client to the loopback server, and the hello-only captures of the probes.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, Stream};
use rama::Service as _;
use rama::dns::client::resolver::DnsAddressResolver;
use rama::extensions::ExtensionsRef as _;
use rama::graceful::Scope;
use rama::http::client::EasyHttpWebClient;
use rama::http::conn::{H2ClientContextParams, TargetHttpVersion};
use rama::http::proto::h2::frame::{
    EarlyFrame, Setting, SettingId, Settings, StreamId, WindowUpdate,
};
use rama::http::proto::h2::{PseudoHeader as RamaPseudoHeader, PseudoHeaderOrder};
use rama::http::{
    Body as RamaBody, Method as RamaMethod, Request as RamaRequest, Version as RamaVersion,
};
use rama::layer::timeout::Timeout;
use rama::net::address::{Domain, Ipv6AddrWithOptZone};
use rama::net::tls::{ApplicationProtocol, TlsAlpn};
use rama::tls::boring::client::BoringClientConfigExt as _;
use rama::tls::boring::core::x509::X509;
use rama::tls::boring::core::x509::store::X509StoreBuilder;
use rama::tls::client::TlsClientConfig;
use rama::tls::{CipherSuite, ProtocolVersion, SignatureScheme, SupportedGroup};
use seleniumbase_rs_stealth::network::capture::CaptureError;
use seleniumbase_rs_stealth::network::capture::stream::{Capture, CapturedH2c};
use seleniumbase_rs_stealth::network::policy::Http3Policy;
use seleniumbase_rs_stealth::network::spec::client_hello::ClientHello;
use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;
use seleniumbase_rs_stealth::network::wire::{WireFormat, WireProtocol, WireRequest};

use crate::server::{HOST, Served, WireServer};

/// How long a probe waits for a hello before it gives up.
const PROBE_WITHIN: Duration = Duration::from_secs(10);
/// Brief grace window when a client finishes after the probe listener closes the socket.
const CAPTURE_GRACE: Duration = Duration::from_millis(100);
/// Maximum response body size read by wire tests.
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// The host name a probe connects to; the client resolves it to the loopback address.
const PROBE_HOST: &str = "probe.test";

/// How the client of an [`exchange`] is set up beyond the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// Whatever the profile negotiates: HTTP/2 against this server.
    Negotiated,
    /// HTTP/1.1 only.
    Http1Only,
}

/// Minimal HTTP/2 preface parameters used by wire baseline tests and capability probes.
#[derive(Debug, Clone)]
pub struct H2ProbeSettings {
    pub initial_settings: Vec<(u16, u32)>,
    pub initial_connection_window_size: u32,
}

/// Static DNS resolver that always returns one loopback IPv4 address for offline probes.
#[derive(Debug, Clone, Copy)]
struct StaticLoopbackDns(Ipv4Addr);

impl DnsAddressResolver for StaticLoopbackDns {
    type Error = io::Error;

    fn lookup_ipv4(
        &self,
        _domain: Domain,
    ) -> impl Stream<Item = Result<Ipv4Addr, Self::Error>> + Send + '_ {
        let ip = self.0;
        stream::once(async move { Ok(ip) })
    }

    fn lookup_ipv6(
        &self,
        _domain: Domain,
    ) -> impl Stream<Item = Result<Ipv6AddrWithOptZone, Self::Error>> + Send + '_ {
        stream::empty()
    }
}

/// Minimal valid TLS 1.2 to 1.3 config offering `h2` and `http/1.1` for probes and baseline tests.
pub fn minimal_tls() -> TlsClientConfig {
    let mut cfg = TlsClientConfig::new()
        .with_min_version(ProtocolVersion::TLSv1_2)
        .with_max_version(ProtocolVersion::TLSv1_3)
        .with_grease(false)
        .with_permute_extensions(true);
    cfg.set_cipher_suites(vec![
        CipherSuite::from(0x1301_u16),
        CipherSuite::from(0x1302_u16),
        CipherSuite::from(0x1303_u16),
        CipherSuite::from(0xC02B_u16),
        CipherSuite::from(0xC02F_u16),
    ]);
    cfg.set_supported_groups(vec![
        SupportedGroup::from(0x001D_u16),
        SupportedGroup::from(0x0017_u16),
    ]);
    cfg.set_key_shares(vec![SupportedGroup::from(0x001D_u16)]);
    cfg.set_signature_schemes(vec![
        SignatureScheme::from(0x0403_u16),
        SignatureScheme::from(0x0804_u16),
        SignatureScheme::from(0x0401_u16),
    ]);
    cfg.set_alpn(
        [ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11]
            .into_iter()
            .collect(),
    );
    cfg.set_ocsp_stapling(false);
    cfg.set_signed_cert_timestamps(false);
    cfg.set_tls12_session_tickets(true);
    cfg.set_encrypted_client_hello(false);
    cfg
}

/// Minimal valid HTTP/2 settings carrying only the required `INITIAL_WINDOW_SIZE` entry.
pub fn minimal_http2() -> H2ProbeSettings {
    H2ProbeSettings {
        initial_settings: vec![(4, 65_535)],
        initial_connection_window_size: 65_535,
    }
}

fn build_h2_params(http2: &H2ProbeSettings) -> Result<H2ClientContextParams, ExchangeError> {
    let entries: Vec<Setting> = http2
        .initial_settings
        .iter()
        .map(|&(id, value)| Setting::new(SettingId::from(id), value))
        .collect();
    let settings = Settings::from_ordered_entries(entries.into_boxed_slice())
        .map_err(|err| ExchangeError::Build(Box::new(err)))?;
    let mut early_frames = vec![EarlyFrame::Settings(settings.clone())];
    let window_update = http2.initial_connection_window_size.saturating_sub(65_535);
    if window_update > 0 {
        early_frames.push(EarlyFrame::WindowUpdate(WindowUpdate::new(
            StreamId::zero(),
            window_update,
        )));
    }
    Ok(H2ClientContextParams {
        initial_settings: Some(Arc::new(settings)),
        headers_pseudo_order: Some(PseudoHeaderOrder::from_iter([
            RamaPseudoHeader::Method,
            RamaPseudoHeader::Authority,
            RamaPseudoHeader::Scheme,
            RamaPseudoHeader::Path,
        ])),
        replay_early_frames: Some(Arc::from(early_frames)),
        init_connection_window_size: Some(65_535),
        adaptive_window: Some(false),
        ..Default::default()
    })
}

/// Sends one request with `profile` to a fresh loopback server and returns what arrived.
///
/// # Panics
///
/// Panics when the exchange fails, naming which side did.
pub async fn exchange(
    profile: &WireFormat,
    shape: RequestShape,
    wire: WireProtocol,
    via: Via,
) -> Served {
    let server = match via {
        Via::Negotiated => WireServer::bind().await,
        Via::Http1Only => WireServer::bind_alpn(&[b"http/1.1"]).await,
    };
    let client = profile
        .client_builder()
        .expect("a client builder")
        .add_root_cert_der(server.trust())
        .resolve(HOST, server.addr())
        .http3(Http3Policy::Disabled)
        .build()
        .expect("a client");
    let headers = profile
        .headers_for(shape, None, wire)
        .expect("the request headers");
    let req = WireRequest {
        method: http::Method::GET,
        url: server.url(),
        headers,
        body: None,
        protocol: match via {
            Via::Negotiated => None,
            Via::Http1Only => Some(WireProtocol::Http1),
        },
    };
    let (arrived, response) =
        tokio::join!(server.serve_one(), client.send(req, MAX_BODY_BYTES, None));
    let arrived = arrived.expect("the server saw a request");
    let response = response.expect("the request completes");
    assert!(response.status.is_success(), "{}", response.status);
    arrived
}

/// Sends one request with an arbitrary `rama` TLS + HTTP/2 config, trusting the loopback server,
/// and returns what arrived.
pub async fn exchange_with(mut tls: TlsClientConfig, http2: H2ProbeSettings) -> Served {
    let server = WireServer::bind().await;
    let mut store = X509StoreBuilder::new().expect("X509 store");
    let cert = X509::from_der(&server.trust()).expect("valid CA DER");
    store.add_cert(cert).expect("add CA cert");
    tls.set_server_verify_cert_store(Arc::new(store.build()));

    let h2_params = build_h2_params(&http2).expect("valid HTTP/2 params");
    let scope = Scope::new();
    let connector = EasyHttpWebClient::connector_builder(scope.clone_weak())
        .with_default_tcp_connector()
        .with_dns_address_resolver(StaticLoopbackDns(Ipv4Addr::LOCALHOST))
        .with_default_proxy_support::<RamaBody>()
        .with_tls_support_using_boringssl_and_default_http_version(tls, RamaVersion::HTTP_11)
        .with_default_http_connector::<RamaBody>()
        .with_default_connection_pool()
        .build_connector();
    let client = EasyHttpWebClient::new(Timeout::new(connector, PROBE_WITHIN));

    let req = RamaRequest::builder()
        .method(RamaMethod::GET)
        .uri(server.url())
        .body(RamaBody::empty())
        .expect("a request");
    req.extensions().insert(h2_params);

    let (arrived, response) = tokio::join!(server.serve_one(), client.serve(req));
    response.expect("the request completes");
    arrived.expect("the server saw a request")
}

/// Errors returned while running a wire probe against `rama` and BoringSSL.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error(transparent)]
    Capture(#[from] CaptureError),
    #[error("client build failed: {0}")]
    Build(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("request failed: {0}")]
    Request(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Builds a `rama` client, makes it dial a listener that reads only the `ClientHello`, and returns
/// that hello.
pub async fn hello_of(tls: TlsClientConfig) -> Result<ClientHello, ExchangeError> {
    let capture = Capture::bind().await?.timeout(PROBE_WITHIN);
    let h2_params = build_h2_params(&minimal_http2())?;
    let scope = Scope::new();
    let connector = EasyHttpWebClient::connector_builder(scope.clone_weak())
        .with_default_tcp_connector()
        .with_dns_address_resolver(StaticLoopbackDns(Ipv4Addr::LOCALHOST))
        .with_default_proxy_support::<RamaBody>()
        .with_tls_support_using_boringssl_and_default_http_version(tls, RamaVersion::HTTP_11)
        .with_default_http_connector::<RamaBody>()
        .with_default_connection_pool()
        .build_connector();
    let client = EasyHttpWebClient::new(Timeout::new(connector, PROBE_WITHIN));

    let url = format!("https://{PROBE_HOST}:{}/", capture.port());
    let req = RamaRequest::builder()
        .method(RamaMethod::GET)
        .uri(url.as_str())
        .body(RamaBody::empty())
        .map_err(|err| ExchangeError::Request(Box::new(err)))?;
    req.extensions().insert(h2_params);

    let accept = capture.accept_client_hello();
    let send = client.serve(req);
    tokio::pin!(accept);
    tokio::pin!(send);

    tokio::select! {
        captured = &mut accept => Ok(captured?.hello),
        res = &mut send => match res {
            Ok(_) => Ok(accept.await?.hello),
            Err(err) => match tokio::time::timeout(CAPTURE_GRACE, accept).await {
                Ok(Ok(captured)) => Ok(captured.hello),
                _ => Err(ExchangeError::Build(Box::new(err))),
            },
        },
    }
}

/// Builds a client for prior-knowledge HTTP/2 over plain TCP, makes it dial a listener that reads
/// the connection start, and returns it.
pub async fn h2c_of(http2: H2ProbeSettings) -> Result<CapturedH2c, ExchangeError> {
    let capture = Capture::bind().await?.timeout(PROBE_WITHIN);
    let h2_params = build_h2_params(&http2)?;
    let scope = Scope::new();
    let connector = EasyHttpWebClient::connector_builder(scope.clone_weak())
        .with_default_tcp_connector()
        .with_default_dns_connector()
        .with_default_proxy_support::<RamaBody>()
        .with_tls_support_using_boringssl_and_default_http_version(
            minimal_tls(),
            RamaVersion::HTTP_11,
        )
        .with_default_http_connector::<RamaBody>()
        .with_default_connection_pool()
        .build_connector();
    let client = EasyHttpWebClient::new(Timeout::new(connector, PROBE_WITHIN));

    let url = format!("http://{}/", capture.addr());
    let req = RamaRequest::builder()
        .method(RamaMethod::GET)
        .uri(url.as_str())
        .body(RamaBody::empty())
        .map_err(|err| ExchangeError::Request(Box::new(err)))?;
    req.extensions().insert(h2_params);
    req.extensions()
        .insert(TargetHttpVersion(RamaVersion::HTTP_2));
    req.extensions().insert(TlsAlpn::http_2());

    let accept = capture.accept_h2c();
    let send = client.serve(req);
    tokio::pin!(accept);
    tokio::pin!(send);

    tokio::select! {
        captured = &mut accept => Ok(captured?),
        res = &mut send => match res {
            Ok(_) => Ok(accept.await?),
            Err(err) => match tokio::time::timeout(CAPTURE_GRACE, accept).await {
                Ok(Ok(captured)) => Ok(captured),
                _ => Err(ExchangeError::Request(Box::new(err))),
            },
        },
    }
}
