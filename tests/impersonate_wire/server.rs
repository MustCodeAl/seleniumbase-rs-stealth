//! A loopback HTTPS server that records what the client sent: its `ClientHello` and the first
//! request, over HTTP/2 or HTTP/1.1, whichever the handshake settles on.
//!
//! It is the WP10 TLS stack (`EphemeralCa`, `acceptor`, `accept`) with the WP6/WP7 readers
//! (`ClientHello`, `read_h2c_preface`, `read_http1_request`), so the proof of the client is made
//! with our own parsers, never with the client's word.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use rama::tls::boring::core::ssl::SslAcceptor;
use seleniumbase_rs_stealth::network::capture::CaptureError;
use seleniumbase_rs_stealth::network::capture::h2::CaptureH2Error;
use seleniumbase_rs_stealth::network::capture::h2::site::h2_reply;
use seleniumbase_rs_stealth::network::capture::stream::{
    Http1Request, http1_response, read_h2c_preface, read_http1_request,
};
use seleniumbase_rs_stealth::network::spec::client_hello::{
    ClientHello, ClientHelloError, MAX_CLIENT_HELLO,
};
use seleniumbase_rs_stealth::network::spec::h2_frames::H2Preface;
use seleniumbase_rs_stealth::network::tls_server::{
    ALPN_HTTP1, DEFAULT_HANDSHAKE_TIMEOUT, TlsServerError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Host;

use crate::loopback_tls::{TestCa, accept, acceptor};

/// The ALPN id of HTTP/2.
const ALPN_H2: &[u8] = b"h2";
/// The host name every test connects to; the client resolves it to the loopback address.
pub const HOST: &str = "wire.test";
/// How long a connection may take to send its hello and its first request.
const WITHIN: Duration = Duration::from_secs(10);
/// How long the server keeps reading after its answer, so the client is not reset mid-response.
const DRAIN: Duration = Duration::from_millis(200);
/// Extra bytes `peek` may hold beyond the largest hello.
const PEEK_SLACK: usize = 1024;

/// Typed error for wire test server helpers.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("capture reader failed: {0}")]
    Capture(#[from] CaptureError),
    #[error("HTTP/2 capture failed: {0}")]
    CaptureH2(#[from] CaptureH2Error),
    #[error("ClientHello failed: {0}")]
    ClientHello(#[from] ClientHelloError),
    #[error("TLS server error: {0}")]
    TlsServer(#[from] TlsServerError),
    #[error("invalid host: {0}")]
    Host(#[from] url::ParseError),
    #[error("timed out: {0}")]
    Timeout(#[from] tokio::time::error::Elapsed),
    #[error("{0}")]
    Detail(String),
}

/// The first request on a connection.
#[derive(Debug)]
pub enum Request {
    /// An HTTP/2 connection start, with the bytes it was decoded from.
    H2 {
        /// The bytes from the connection preface to the end of the first header block.
        raw: Vec<u8>,
        /// What the frames say.
        preface: H2Preface,
    },
    /// An HTTP/1 request.
    Http1(Http1Request),
}

/// What a connection showed.
#[derive(Debug)]
pub struct Served {
    /// The parsed `ClientHello`.
    pub hello: ClientHello,
    /// The ALPN protocol the handshake settled on.
    pub alpn: Option<Vec<u8>>,
    /// The first request.
    pub request: Request,
}

impl Served {
    /// The HTTP/2 preface, panicking with a message when the connection was HTTP/1.
    pub fn h2(&self) -> &H2Preface {
        match &self.request {
            Request::H2 { preface, .. } => preface,
            Request::Http1(_) => panic!("the connection settled on HTTP/1.1, not HTTP/2"),
        }
    }

    /// The HTTP/1 request, panicking with a message when the connection was HTTP/2.
    pub fn http1(&self) -> &Http1Request {
        match &self.request {
            Request::Http1(request) => request,
            Request::H2 { raw, .. } => {
                panic!(
                    "the connection settled on HTTP/2 ({} raw bytes), not HTTP/1.1",
                    raw.len()
                )
            }
        }
    }
}

/// A server with its own certificate authority, bound to the loopback address.
pub struct WireServer {
    listener: TcpListener,
    addr: SocketAddr,
    ca: TestCa,
    acceptor: SslAcceptor,
}

impl WireServer {
    /// Binds `127.0.0.1` on a port the system picks and creates a CA for this server alone.
    pub async fn bind() -> Self {
        Self::bind_alpn(&[ALPN_H2, ALPN_HTTP1]).await
    }

    /// Binds `127.0.0.1` advertising only `alpn` protocols in TLS ALPN negotiation.
    pub async fn bind_alpn(alpn: &[&[u8]]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("binds the loopback address");
        let addr = listener.local_addr().expect("a bound address");
        Self {
            listener,
            addr,
            ca: TestCa::generate().expect("a CA"),
            acceptor: acceptor(alpn).expect("an acceptor"),
        }
    }

    /// The address the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The URL of the server's root.
    pub fn url(&self) -> String {
        format!("https://{HOST}:{}/", self.addr.port())
    }

    /// The DER-encoded certificate of this server's CA, for `add_root_cert_der`.
    pub fn trust(&self) -> Vec<u8> {
        self.ca.certificate_der().expect("the CA as DER")
    }

    /// Accepts one connection, completes its handshake, reads its first request, answers it
    /// and returns what was seen.
    pub async fn serve_one(&self) -> Result<Served, ServerError> {
        let (tcp, _peer) = self.listener.accept().await?;
        let hello = peek_hello(&tcp).await?;
        if hello.sni.as_deref() != Some(HOST) {
            return Err(ServerError::Detail(format!(
                "unexpected server name {:?}",
                hello.sni
            )));
        }
        let host = Host::parse(HOST)?;
        let leaf = self.ca.leaf_for_now(&host)?;
        let mut tls = accept(&self.acceptor, &leaf, tcp, DEFAULT_HANDSHAKE_TIMEOUT).await?;
        let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
        let request = if alpn.as_deref() == Some(ALPN_H2) {
            let (raw, preface) = read_h2c_preface(&mut tls, WITHIN).await?;
            let reply = h2_reply(preface.request_stream_id, None)?;
            tls.write_all(&reply).await?;
            Request::H2 { raw, preface }
        } else {
            let request = read_http1_request(&mut tls, WITHIN).await?;
            let reply = http1_response(200, "OK", &[], &[]);
            tls.write_all(&reply).await?;
            Request::Http1(request)
        };
        tls.flush().await?;
        drain(&mut tls).await;
        Ok(Served {
            hello,
            alpn,
            request,
        })
    }
}

/// Reads and parses the `ClientHello` waiting on `tcp`, leaving the bytes for the handshake.
async fn peek_hello(tcp: &TcpStream) -> Result<ClientHello, ServerError> {
    let work = async {
        let mut buf = vec![0_u8; MAX_CLIENT_HELLO + PEEK_SLACK];
        loop {
            let seen = tcp.peek(&mut buf).await?;
            if seen == 0 {
                return Err(ServerError::Detail(
                    "the client closed before a hello".to_owned(),
                ));
            }
            let prefix = buf.get(..seen).unwrap_or_default();
            let needed = ClientHello::needed_len(prefix)?;
            if let Some(end) = needed.filter(|&end| end <= seen) {
                let records = prefix.get(..end).unwrap_or_default();
                return Ok(ClientHello::parse(records)?);
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(WITHIN, work).await?
}

/// Reads and drops what the client still sends for a moment, then closes.
async fn drain<S>(tls: &mut S)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut sink = [0_u8; 1024];
    let reading = async {
        while let Ok(read) = tls.read(&mut sink).await {
            if read == 0 {
                break;
            }
        }
    };
    let _timed_out = tokio::time::timeout(DRAIN, reading).await;
    let _closed = tls.shutdown().await;
}
