//! Loopback P-256 CA, BoringSSL acceptor, and HTTP/1.1 connection driver for `examples/stealth_support/shop.rs`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rama::extensions::{Extensions, ExtensionsRef};
use rama::graceful::WeakScope;
use rama::http::server::HttpServer;
use rama::http::{Request, Response};
use rama::service::service_fn;
use rama::tls::boring::core::asn1::Asn1Time;
use rama::tls::boring::core::bn::{BigNum, MsbOption};
use rama::tls::boring::core::ec::{EcGroup, EcKey};
use rama::tls::boring::core::hash::MessageDigest;
use rama::tls::boring::core::nid::Nid;
use rama::tls::boring::core::pkey::{PKey, Private};
use rama::tls::boring::core::ssl::{
    AlpnError, NameType, Ssl, SslAcceptor, SslMethod, SslOptions, SslSessionCacheMode, SslVersion,
};
use rama::tls::boring::core::tokio::{SslStream, SslStreamBuilder};
use rama::tls::boring::core::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use rama::tls::boring::core::x509::{X509, X509Builder, X509Name, X509NameRef};
use seleniumbase_rs_stealth::network::tls_server::TlsServerError;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use url::Host;

const CA_ORG: &str = "seleniumbase-rs-example";
const CA_CN: &str = "seleniumbase-rs loopback example CA";
const CA_VALIDITY_DAYS: u32 = 7;

/// Signed leaf certificate paired with its issuer CA certificate and private key.
pub struct LoopbackLeaf {
    pub host: String,
    pub cert: X509,
    pub ca_cert: X509,
    pub key: PKey<Private>,
}

impl fmt::Debug for LoopbackLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackLeaf")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// Ephemeral in-memory P-256 CA for loopback example HTTPS servers.
pub struct LoopbackCa {
    cert: X509,
    key: PKey<Private>,
    leaves: Mutex<HashMap<String, Arc<LoopbackLeaf>>>,
}

impl fmt::Debug for LoopbackCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackCa").finish_non_exhaustive()
    }
}

impl LoopbackCa {
    /// Generates a fresh self-signed P-256 CA.
    pub fn generate() -> Result<Self, TlsServerError> {
        let key = generate_p256_key()?;
        let mut name_builder = X509Name::builder().map_err(ssl_err)?;
        name_builder
            .append_entry_by_nid(Nid::ORGANIZATIONNAME, CA_ORG)
            .map_err(ssl_err)?;
        name_builder
            .append_entry_by_nid(Nid::COMMONNAME, CA_CN)
            .map_err(ssl_err)?;
        let name = name_builder.build();

        let mut builder = new_v3_builder(&name, &name, &key, CA_VALIDITY_DAYS)?;
        let bc = BasicConstraints::new()
            .critical()
            .ca()
            .pathlen(0)
            .build()
            .map_err(ssl_err)?;
        builder.append_extension(&bc).map_err(ssl_err)?;

        let ku = KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .map_err(ssl_err)?;
        builder.append_extension(&ku).map_err(ssl_err)?;

        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .map_err(ssl_err)?;
        builder.append_extension(&ski).map_err(ssl_err)?;

        builder
            .sign(&key, MessageDigest::sha256())
            .map_err(ssl_err)?;

        Ok(Self {
            cert: builder.build(),
            key,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// Returns the DER-encoded CA certificate bytes.
    pub fn certificate_der(&self) -> Result<Vec<u8>, TlsServerError> {
        self.cert.to_der().map_err(ssl_err)
    }

    /// Issues (or returns from cache) a P-256 leaf certificate for `host`.
    pub fn leaf_for_now(&self, host: &Host<String>) -> Result<Arc<LoopbackLeaf>, TlsServerError> {
        let canonical = host.to_string().to_ascii_lowercase();
        let bare = canonical
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if let Some(existing) = self.leaves.lock().map_err(ssl_err)?.get(&bare).cloned() {
            return Ok(existing);
        }

        let leaf = Arc::new(self.sign_leaf(host, bare.clone())?);
        self.leaves
            .lock()
            .map_err(ssl_err)?
            .insert(bare, Arc::clone(&leaf));
        Ok(leaf)
    }

    fn sign_leaf(&self, host: &Host<String>, bare: String) -> Result<LoopbackLeaf, TlsServerError> {
        let leaf_key = generate_p256_key()?;
        let mut name_builder = X509Name::builder().map_err(ssl_err)?;
        name_builder
            .append_entry_by_nid(Nid::COMMONNAME, &bare)
            .map_err(ssl_err)?;
        let subject = name_builder.build();

        let mut builder = new_v3_builder(
            &subject,
            self.cert.subject_name(),
            &leaf_key,
            CA_VALIDITY_DAYS,
        )?;
        let bc = BasicConstraints::new()
            .critical()
            .build()
            .map_err(ssl_err)?;
        builder.append_extension(&bc).map_err(ssl_err)?;

        let ku = KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .map_err(ssl_err)?;
        builder.append_extension(&ku).map_err(ssl_err)?;

        let eku = ExtendedKeyUsage::new()
            .server_auth()
            .build()
            .map_err(ssl_err)?;
        builder.append_extension(&eku).map_err(ssl_err)?;

        let mut san = SubjectAlternativeName::new();
        match host {
            Host::Domain(_) => {
                san.dns(&bare);
            }
            Host::Ipv4(_) | Host::Ipv6(_) => {
                san.ip(&bare);
            }
        }
        let san_ext = san
            .build(&builder.x509v3_context(Some(&self.cert), None))
            .map_err(ssl_err)?;
        builder.append_extension(&san_ext).map_err(ssl_err)?;

        let aki = AuthorityKeyIdentifier::new()
            .keyid(false)
            .issuer(false)
            .build(&builder.x509v3_context(Some(&self.cert), None))
            .map_err(ssl_err)?;
        builder.append_extension(&aki).map_err(ssl_err)?;

        builder
            .sign(&self.key, MessageDigest::sha256())
            .map_err(ssl_err)?;

        Ok(LoopbackLeaf {
            host: bare,
            cert: builder.build(),
            ca_cert: self.cert.clone(),
            key: leaf_key,
        })
    }
}

/// Builds a BoringSSL `SslAcceptor` preferring `alpn`.
pub fn acceptor(alpn: &[&[u8]]) -> Result<SslAcceptor, TlsServerError> {
    let mut builder =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(ssl_err)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(ssl_err)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(ssl_err)?;
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.set_options(SslOptions::NO_TICKET);

    let preferred: Vec<Vec<u8>> = alpn.iter().map(|proto| (*proto).to_vec()).collect();
    builder.set_alpn_select_callback(move |_ssl, offered| {
        for wanted in &preferred {
            if let Some(matched) = find_alpn(offered, wanted) {
                return Ok(matched);
            }
        }
        Err(AlpnError::ALERT_FATAL)
    });
    Ok(builder.build())
}

/// Runs a server TLS handshake on `io` using `leaf`, enforcing `timeout` and SNI match.
pub async fn accept<S>(
    server: &SslAcceptor,
    leaf: &LoopbackLeaf,
    io: S,
    timeout: Duration,
) -> Result<SslStream<S>, TlsServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ssl = Ssl::new(server.context()).map_err(ssl_err)?;
    ssl.set_certificate(&leaf.cert).map_err(ssl_err)?;
    ssl.add_chain_cert(&leaf.ca_cert).map_err(ssl_err)?;
    ssl.set_private_key(&leaf.key).map_err(ssl_err)?;

    let tls = tokio::time::timeout(timeout, SslStreamBuilder::new(ssl, io).accept())
        .await
        .map_err(|_elapsed| TlsServerError::HandshakeTimeout(timeout))?
        .map_err(ssl_err)?;

    if let Some(sni) = tls.ssl().servername(NameType::HOST_NAME)
        && !sni.eq_ignore_ascii_case(&leaf.host)
    {
        return Err(TlsServerError::SniMismatch {
            sni: sni.to_owned(),
            expected: leaf.host.clone(),
        });
    }
    Ok(tls)
}

#[derive(Debug)]
struct ExtIo<S> {
    inner: S,
    extensions: Extensions,
}

impl<S> ExtensionsRef for ExtIo<S> {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ExtIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ExtIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Serves HTTP/1.1 requests on `stream` using `rama::http::server::HttpServer`.
pub async fn serve_http1<IO, F, Fut>(stream: IO, handler: F)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<Response, Infallible>> + Send + 'static,
{
    let wrapped = ExtIo {
        inner: stream,
        extensions: Extensions::default(),
    };
    let _served = HttpServer::new_http1(WeakScope::detached())
        .serve(wrapped, service_fn(handler))
        .await;
}

fn generate_p256_key() -> Result<PKey<Private>, TlsServerError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(ssl_err)?;
    let ec_key = EcKey::generate(&group).map_err(ssl_err)?;
    PKey::from_ec_key(ec_key).map_err(ssl_err)
}

fn new_v3_builder(
    subject: &X509NameRef,
    issuer: &X509NameRef,
    pubkey: &PKey<Private>,
    validity_days: u32,
) -> Result<X509Builder, TlsServerError> {
    let mut builder = X509Builder::new().map_err(ssl_err)?;
    builder.set_version(2).map_err(ssl_err)?;

    let mut serial_bn = BigNum::new().map_err(ssl_err)?;
    serial_bn
        .rand(127, MsbOption::ONE, false)
        .map_err(ssl_err)?;
    let serial = serial_bn.to_asn1_integer().map_err(ssl_err)?;
    builder.set_serial_number(&serial).map_err(ssl_err)?;
    builder.set_subject_name(subject).map_err(ssl_err)?;
    builder.set_issuer_name(issuer).map_err(ssl_err)?;
    builder.set_pubkey(pubkey).map_err(ssl_err)?;

    let not_before = Asn1Time::days_from_now(0).map_err(ssl_err)?;
    let not_after = Asn1Time::days_from_now(validity_days).map_err(ssl_err)?;
    builder.set_not_before(&not_before).map_err(ssl_err)?;
    builder.set_not_after(&not_after).map_err(ssl_err)?;
    Ok(builder)
}

fn find_alpn<'a>(mut offered: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    while let Some((&len, rest)) = offered.split_first() {
        let len = usize::from(len);
        let proto = rest.get(..len)?;
        if proto == wanted {
            return Some(proto);
        }
        offered = rest.get(len..)?;
    }
    None
}

fn ssl_err(err: impl fmt::Display) -> TlsServerError {
    TlsServerError::Ssl(err.to_string().into())
}
