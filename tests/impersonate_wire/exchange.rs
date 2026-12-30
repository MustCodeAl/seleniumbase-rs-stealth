//! One request from a client to the loopback server, and the hello-only captures of the probes.

use std::time::Duration;

use phantom::profile::{
    CipherSuite, ClientHelloExtensionOrder, ClientProfile, EchSettings, Http2HpackSettings,
    Http2IdleTimeout, Http2PseudoHeader, Http2Setting, Http2Settings, Http2StreamSettings,
    NamedGroup, SessionTicketOrder, SessionTickets, SignatureScheme, TlsSettings, TlsVersionRange,
};
use phantom::{HttpProtocol, RequestTimeouts};
use seleniumbase_rs_stealth::network::capture::CaptureError;
use seleniumbase_rs_stealth::network::capture::stream::{Capture, CapturedH2c};
use seleniumbase_rs_stealth::network::spec::client_hello::ClientHello;
use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;
use seleniumbase_rs_stealth::network::wire::{WireFormat, WireProtocol};

use crate::server::{HOST, Served, WireServer};

/// How long a probe waits for a hello before it gives up.
const PROBE_WITHIN: Duration = Duration::from_secs(10);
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

/// Minimal valid TLS 1.2–1.3 settings offering `h2` and `http/1.1` for probes and baseline tests.
pub fn minimal_tls() -> TlsSettings {
    TlsSettings {
        versions: TlsVersionRange::TLS12_TO_TLS13,
        cipher_suites: vec![
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::Chacha20Poly1305Sha256,
            CipherSuite::EcdheEcdsaAes128GcmSha256,
            CipherSuite::EcdheRsaAes128GcmSha256,
        ],
        groups: vec![NamedGroup::X25519, NamedGroup::Secp256r1],
        key_shares: vec![NamedGroup::X25519],
        signature_schemes: vec![
            SignatureScheme::EcdsaSecp256r1Sha256,
            SignatureScheme::RsaPssRsaeSha256,
            SignatureScheme::RsaPkcs1Sha256,
        ],
        delegated_credential_schemes: Vec::new(),
        alpn_protocols: vec![Box::from(&b"h2"[..]), Box::from(&b"http/1.1"[..])],
        alps: None,
        certificate_compression: Vec::new(),
        session_tickets: SessionTickets::enabled(2).expect("valid ticket count"),
        session_ticket_order: SessionTicketOrder::NewestFirst,
        session_ticket_extension_when_resuming: true,
        tcp_early_data: false,
        record_size_limit: None,
        tls12_extensions_in_tls13_client_hello: false,
        requested_trust_anchor_ids: None,
        grease: false,
        grease_signature_algorithms: false,
        extension_order: ClientHelloExtensionOrder::Permuted,
        ech: EchSettings::Disabled,
        request_ocsp_staple: false,
        request_signed_certificate_timestamps: false,
        aes_hardware: true,
        close_notify: false,
    }
}

/// Minimal valid HTTP/2 settings carrying only the required `INITIAL_WINDOW_SIZE` entry.
pub fn minimal_http2() -> Http2Settings {
    Http2Settings {
        initial_settings: vec![Http2Setting::InitialWindowSize(65_535)],
        initial_connection_window_size: 65_535,
        initial_stream_window_target: None,
        pseudo_header_order: vec![
            Http2PseudoHeader::Method,
            Http2PseudoHeader::Authority,
            Http2PseudoHeader::Scheme,
            Http2PseudoHeader::Path,
        ],
        extended_connect_pseudo_header_order: None,
        headers_priority: None,
        extended_connect_priority: None,
        hpack: Http2HpackSettings::default(),
        streams: Http2StreamSettings::default(),
        preface_ping_after: None,
        ping_timeout: None,
        ping_failure_retries: 0,
        idle_ping_after: None,
        idle_ping_timeout: None,
        idle_timeout: Http2IdleTimeout::Unlimited,
    }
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
        .add_root_certificate_der(server.trust())
        .resolve(HOST, [server.addr().ip()])
        .build()
        .expect("a client");
    let url = server.url();
    let request = match via {
        Via::Negotiated => client.get(&url),
        Via::Http1Only => client.get_with_protocol(HttpProtocol::Http1, &url),
    }
    .expect("a request");
    let request = profile
        .apply(request, shape, None, wire)
        .expect("the request headers");
    let (arrived, response) = tokio::join!(server.serve_one(), request.send());
    let arrived = arrived.expect("the server saw a request");
    let response = response.expect("the request completes");
    assert!(response.status().is_success(), "{}", response.status());
    arrived
}

/// Sends one request with an arbitrary `ClientProfile`, trusting the loopback server, and
/// returns what arrived.
pub async fn exchange_with(profile: ClientProfile) -> Served {
    let server = WireServer::bind().await;
    let client = phantom::Client::builder(profile)
        .add_root_certificate_der(server.trust())
        .resolve(HOST, [server.addr().ip()])
        .build()
        .expect("a client");
    let url = server.url();
    let request = client.get(&url).expect("a request");
    let (arrived, response) = tokio::join!(server.serve_one(), request.send());
    response.expect("the request completes");
    arrived.expect("the server saw a request")
}

/// Builds a client, makes it dial a listener that reads only the `ClientHello`, and returns
/// that hello.
///
/// The handshake never completes, which is all a probe of the hello needs. A client that cannot
/// be built (an option `BoringSSL` or `phantom` refuses) is an `Err` with the reason.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error(transparent)]
    Capture(#[from] CaptureError),
    #[error("{0:?}")]
    Build(#[source] phantom::BuildError),
    #[error("{0:?}")]
    Request(#[source] phantom::RequestError),
}

pub async fn hello_of(tls: TlsSettings) -> Result<ClientHello, ExchangeError> {
    let capture = Capture::bind().await?.timeout(PROBE_WITHIN);
    let offers_h2 = tls
        .alpn_protocols
        .iter()
        .any(|protocol| protocol.as_ref() == b"h2");
    let mut profile = ClientProfile::new(tls);
    if offers_h2 {
        profile = profile.with_http2(minimal_http2());
    }
    let client = phantom::Client::builder(profile)
        .resolve(PROBE_HOST, [capture.addr().ip()])
        .request_timeouts(RequestTimeouts::new().connect(PROBE_WITHIN))
        .build()
        .map_err(ExchangeError::Build)?;
    let url = format!("https://{PROBE_HOST}:{}/", capture.port());
    let request = if offers_h2 {
        client.get(&url)
    } else {
        client.get_with_protocol(HttpProtocol::Http1, &url)
    }
    .map_err(ExchangeError::Request)?;
    let (captured, _refused) = tokio::join!(capture.accept_client_hello(), request.send());
    Ok(captured?.hello)
}

/// Builds a client for prior-knowledge HTTP/2 over plain TCP, makes it dial a listener that
/// reads the connection start, and returns it.
pub async fn h2c_of(http2: Http2Settings) -> Result<CapturedH2c, ExchangeError> {
    let capture = Capture::bind().await?.timeout(PROBE_WITHIN);
    let profile = ClientProfile::new(minimal_tls()).with_http2(http2);
    let client = phantom::Client::builder(profile)
        .request_timeouts(RequestTimeouts::new().connect(PROBE_WITHIN))
        .build()
        .map_err(ExchangeError::Build)?;
    let url = format!("http://{}/", capture.addr());
    let request = client
        .get_with_protocol(HttpProtocol::Http2, &url)
        .map_err(ExchangeError::Request)?;
    let (captured, _answered) = tokio::join!(capture.accept_h2c(), request.send());
    Ok(captured?)
}
