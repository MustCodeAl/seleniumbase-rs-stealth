//! Ephemeral loopback CA and dynamic leaf issuance backed by `rama-tls-boring`.

mod ca;

use std::time::Duration;

use rama::tls::boring::core::ssl::{
    AlpnError, NameType, Ssl, SslAcceptor, SslMethod, SslOptions, SslSessionCacheMode, SslVersion,
};
use rama::tls::boring::core::tokio::{HandshakeError, SslStream, SslStreamBuilder};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

pub use ca::EphemeralCa;
pub(crate) use ca::LeafCert;
#[cfg(test)]
pub(crate) use ca::spki_pin_of;

/// The ALPN id of HTTP/1.1.
pub const ALPN_HTTP1: &[u8] = b"http/1.1";
/// Default TLS handshake timeout for MITM browser connections.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Options controlling the lifetime of [`EphemeralCa`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaOptions {
    ca_validity_days: u32,
}

impl Default for CaOptions {
    fn default() -> Self {
        Self {
            ca_validity_days: 7,
        }
    }
}

impl CaOptions {
    /// Creates default CA options (7-day validity).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the CA validity window in days (`1..=30`).
    #[must_use]
    pub fn ca_validity_days(mut self, days: u32) -> Self {
        self.ca_validity_days = days;
        self
    }

    pub(crate) fn validity_days(self) -> u32 {
        self.ca_validity_days
    }

    pub(crate) fn validate(self) -> Result<(), TlsServerError> {
        if !(1..=30).contains(&self.ca_validity_days) {
            return Err(TlsServerError::InvalidOptions(
                "ca_validity_days must be between 1 and 30",
            ));
        }
        Ok(())
    }
}

/// Errors returned while constructing or using [`EphemeralCa`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TlsServerError {
    /// Invalid CA options.
    #[error("invalid CA options: {0}")]
    InvalidOptions(&'static str),
    /// BoringSSL error while generating keys, signing certificates, or running a handshake.
    #[error("TLS CA error: {0}")]
    Ssl(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Handshake exceeded the configured timeout.
    #[error("TLS handshake timed out after {0:?}")]
    HandshakeTimeout(Duration),
    /// Client SNI did not match the expected leaf host.
    #[error("TLS SNI `{sni}` did not match expected host `{expected}`")]
    SniMismatch {
        /// SNI sent by the client.
        sni: String,
        /// Host name the leaf was issued for.
        expected: String,
    },
}

impl TlsServerError {
    pub(crate) fn ssl<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self::Ssl(err.into())
    }
}

/// Builds a BoringSSL `SslAcceptor` preferring the exact `alpn` protocol list.
pub(crate) fn acceptor(alpn: &[&[u8]]) -> Result<SslAcceptor, TlsServerError> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        .map_err(TlsServerError::ssl)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(TlsServerError::ssl)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(TlsServerError::ssl)?;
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

/// Runs a server TLS handshake on `io` using `leaf`, enforcing `timeout` and SNI matching.
pub(crate) async fn accept<S>(
    server: &SslAcceptor,
    leaf: &LeafCert,
    io: S,
    timeout: Duration,
) -> Result<SslStream<S>, TlsServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ssl = Ssl::new(server.context()).map_err(TlsServerError::ssl)?;
    ssl.set_certificate(&leaf.cert)
        .map_err(TlsServerError::ssl)?;
    ssl.add_chain_cert(&leaf.ca_cert)
        .map_err(TlsServerError::ssl)?;
    ssl.set_private_key(&leaf.key)
        .map_err(TlsServerError::ssl)?;

    let tls = tokio::time::timeout(timeout, SslStreamBuilder::new(ssl, io).accept())
        .await
        .map_err(|_elapsed| TlsServerError::HandshakeTimeout(timeout))?
        .map_err(|err| handshake_error(&err))?;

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

fn handshake_error<S>(err: &HandshakeError<S>) -> TlsServerError {
    if let Some(stack) = err.as_ssl_error_stack() {
        return TlsServerError::ssl(stack);
    }
    if let Some(io_err) = err.as_io_error() {
        return TlsServerError::ssl(std::io::Error::new(io_err.kind(), io_err.to_string()));
    }
    TlsServerError::ssl(std::io::Error::other(err.to_string()))
}

#[cfg(test)]
mod tests;
