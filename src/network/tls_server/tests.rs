//! Real TLS handshakes over loopback sockets, leaf issuance, and CA key hygiene.

use std::sync::Arc;
use std::time::Duration;

use rama::tls::boring::core::ssl::{
    Ssl, SslAlert, SslConnector, SslMethod, SslVerifyError, SslVerifyMode,
};
use rama::tls::boring::core::tokio::{HandshakeError, SslStream, SslStreamBuilder};
use rama::tls::boring::core::x509::{X509, X509Ref};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Host;

use super::{
    ALPN_HTTP1, CaOptions, DEFAULT_HANDSHAKE_TIMEOUT, EphemeralCa, LeafCert, TlsServerError,
    accept, acceptor, spki_pin_of,
};

const PING: &[u8; 4] = b"ping";
const PONG: &[u8; 4] = b"pong";
const CHROME_ALPN: &[u8] = b"\x02h2\x08http/1.1";
const H2_ONLY_ALPN: &[u8] = b"\x02h2";

fn host(name: &str) -> Host<String> {
    Host::parse(name).expect("test host parses")
}

fn pinned_connector(pins: Vec<String>, alpn: &[u8]) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).expect("connector builder");
    builder.set_alpn_protos(alpn).expect("client ALPN offer");
    builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let refuse = SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE);
        let chain = ssl.peer_cert_chain().ok_or(refuse)?;
        let pinned = chain
            .iter()
            .any(|cert| spki_pin_of(cert).is_ok_and(|pin| pins.contains(&pin)));
        if pinned { Ok(()) } else { Err(refuse) }
    });
    builder.build()
}

fn client_ssl(connector: &SslConnector, server_name: &str, sni: bool) -> Ssl {
    connector
        .configure()
        .expect("client configuration")
        .use_server_name_indication(sni)
        .into_ssl(Some(server_name))
        .expect("client session")
}

async fn serve_once(leaf: Arc<LeafCert>) -> (u16, JoinHandle<Result<(), TlsServerError>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local address").port();
    let server = acceptor(&[ALPN_HTTP1]).expect("acceptor");
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept tcp");
        let mut tls = accept(&server, &leaf, tcp, DEFAULT_HANDSHAKE_TIMEOUT).await?;
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, PING);
        tls.write_all(PONG).await.expect("write pong");
        tls.flush().await.expect("flush pong");
        Ok::<(), TlsServerError>(())
    });
    (port, task)
}

async fn connect(port: u16, ssl: Ssl) -> Result<SslStream<TcpStream>, HandshakeError<TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect tcp");
    SslStreamBuilder::new(ssl, tcp).connect().await
}

async fn ping(tls: &mut SslStream<TcpStream>) {
    tls.write_all(PING).await.expect("write ping");
    let mut buf = [0_u8; 4];
    tls.read_exact(&mut buf).await.expect("read pong");
    assert_eq!(&buf, PONG);
}

fn dns_names(cert: &X509Ref) -> Vec<String> {
    cert.subject_alt_names().map_or_else(Vec::new, |names| {
        names
            .iter()
            .filter_map(|name| name.dnsname().map(str::to_owned))
            .collect()
    })
}

fn ip_addresses(cert: &X509Ref) -> Vec<Vec<u8>> {
    cert.subject_alt_names().map_or_else(Vec::new, |names| {
        names
            .iter()
            .filter_map(|name| name.ipaddress().map(<[u8]>::to_vec))
            .collect()
    })
}

#[tokio::test]
async fn a_client_pinned_to_the_ca_reaches_the_leaf_of_its_host() {
    let ca = EphemeralCa::generate().expect("CA");
    let leaf = ca.leaf_for(&host("example.test")).expect("leaf");
    let (port, server) = serve_once(Arc::clone(&leaf)).await;
    let connector = pinned_connector(ca.spki_pins().to_vec(), CHROME_ALPN);
    let mut tls = connect(port, client_ssl(&connector, "example.test", true))
        .await
        .expect("handshake with pinned CA");
    assert_eq!(tls.ssl().selected_alpn_protocol(), Some(ALPN_HTTP1));
    let peer = tls.ssl().peer_certificate().expect("server certificate");
    assert_eq!(dns_names(&peer), vec!["example.test".to_owned()]);
    assert_eq!(ip_addresses(&peer), Vec::<Vec<u8>>::new());
    ping(&mut tls).await;
    server.await.expect("server task").expect("server side");
}

#[tokio::test]
async fn a_client_pinned_to_another_ca_fails_the_handshake() {
    let ca = EphemeralCa::generate().expect("CA");
    let other = EphemeralCa::generate().expect("other CA");
    let leaf = ca.leaf_for(&host("example.test")).expect("leaf");
    let (port, server) = serve_once(Arc::clone(&leaf)).await;
    let connector = pinned_connector(other.spki_pins().to_vec(), CHROME_ALPN);
    assert!(
        connect(port, client_ssl(&connector, "example.test", true))
            .await
            .is_err()
    );
    let _ = server.await;
}

#[tokio::test]
async fn an_ip_host_is_served_without_sni() {
    let ca = EphemeralCa::generate().expect("CA");
    let leaf = ca.leaf_for(&host("127.0.0.1")).expect("ip leaf");
    let (port, server) = serve_once(Arc::clone(&leaf)).await;
    let connector = pinned_connector(ca.spki_pins().to_vec(), CHROME_ALPN);
    let mut tls = connect(port, client_ssl(&connector, "127.0.0.1", false))
        .await
        .expect("IP handshake");
    let peer = tls.ssl().peer_certificate().expect("server cert");
    assert_eq!(ip_addresses(&peer), vec![vec![127, 0, 0, 1]]);
    ping(&mut tls).await;
    server.await.expect("server task").expect("server side");
}

#[tokio::test]
async fn an_sni_naming_another_host_is_refused() {
    let ca = EphemeralCa::generate().expect("CA");
    let leaf = ca.leaf_for(&host("example.test")).expect("leaf");
    let (port, server) = serve_once(Arc::clone(&leaf)).await;
    let connector = pinned_connector(ca.spki_pins().to_vec(), CHROME_ALPN);
    if let Err(err) = connect(port, client_ssl(&connector, "other.test", true)).await {
        tracing::debug!(%err, "client observed expected SNI rejection");
    }
    let err = server
        .await
        .expect("server task")
        .expect_err("mismatched SNI refused");
    assert!(matches!(err, TlsServerError::SniMismatch { .. }));
}

#[tokio::test]
async fn a_client_without_http1_in_its_alpn_offer_is_refused() {
    let ca = EphemeralCa::generate().expect("CA");
    let leaf = ca.leaf_for(&host("example.test")).expect("leaf");
    let (port, server) = serve_once(Arc::clone(&leaf)).await;
    let connector = pinned_connector(ca.spki_pins().to_vec(), H2_ONLY_ALPN);
    assert!(
        connect(port, client_ssl(&connector, "example.test", true))
            .await
            .is_err()
    );
    let _ = server.await;
}

#[test]
fn the_same_host_gets_the_same_cached_leaf() {
    let ca = EphemeralCa::generate().expect("CA");
    let first = ca.leaf_for(&host("Example.Test")).expect("first");
    let second = ca.leaf_for(&host("example.test")).expect("second");
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(ca.cached_leaves(), 1);
}

#[test]
fn options_outside_bounds_are_refused() {
    assert!(matches!(
        EphemeralCa::generate_with(CaOptions::new().ca_validity_days(0)),
        Err(TlsServerError::InvalidOptions(_))
    ));
    assert!(matches!(
        EphemeralCa::generate_with(CaOptions::new().ca_validity_days(31)),
        Err(TlsServerError::InvalidOptions(_))
    ));
}

#[test]
fn rama_tls_configs_and_pem_der_exports_build_cleanly() {
    let ca = EphemeralCa::generate().expect("CA");
    assert!(ca.rama_tls_server_config().is_ok());
    assert!(ca.rama_quic_tls_server_config().is_ok());
    let pem = ca.certificate_pem().expect("PEM");
    let der = ca.certificate_der().expect("DER");
    let parsed_pem = X509::from_pem(pem.as_bytes()).expect("parses PEM");
    let parsed_der = X509::from_der(&der).expect("parses DER");
    assert_eq!(
        parsed_pem.to_der().expect("der"),
        parsed_der.to_der().expect("der")
    );
    assert_eq!(
        ca.chrome_spki_switch(),
        format!("--ignore-certificate-errors-spki-list={}", ca.spki_pin())
    );
    assert_eq!(ca.spki_launch_arg(), ca.chrome_spki_switch());
}

#[test]
fn debug_output_never_shows_a_private_key() {
    let ca = EphemeralCa::generate().expect("CA");
    let shown = format!("{ca:?}");
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains("PRIVATE KEY"), "{shown}");
    assert_eq!(DEFAULT_HANDSHAKE_TIMEOUT, Duration::from_secs(10));
}
#[test]
fn the_tls_server_code_has_no_file_io() {
    let sources = [
        ("mod.rs", include_str!("mod.rs")),
        ("ca.rs", include_str!("ca.rs")),
    ];
    let forbidden = ["std::fs", "fs::", "File::", "OpenOptions", "tempfile"];
    for (file, source) in sources {
        for needle in forbidden {
            assert!(!source.contains(needle), "{file} mentions {needle}");
        }
    }
}
