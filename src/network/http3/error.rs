//! Error types for the native in-process HTTP/3 client layer.

/// Why an HTTP/3 request got no response.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Http3Error {
    /// Reading a configured certificate or local resource failed.
    #[error("HTTP/3 I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// Serializing a JSON request body failed.
    #[error("JSON codec failed for HTTP/3 request: {0}")]
    Json(#[from] serde_json::Error),
    /// Resolving or instantiating the `phantom-profile` HTTP/3 profile failed.
    #[error("HTTP/3 profile `{profile}` is invalid: {message}")]
    Profile {
        /// The profile selector that failed.
        profile: String,
        /// Why profile resolution or instantiation failed.
        message: String,
    },
    /// Looking up or instantiating a `phantom-profile` catalog entry failed.
    #[error("HTTP/3 profile `{profile}` catalog lookup failed: {source}")]
    ProfileCatalog {
        /// The profile selector that failed.
        profile: String,
        /// Underlying `phantom-profile` catalog error.
        #[source]
        source: phantom::profile::catalog::CatalogError,
    },
    /// Configuring the HTTP/3 proxy route failed.
    #[error("HTTP/3 proxy configuration failed: {0}")]
    Proxy(String),
    /// Configuring a SOCKS5 proxy for HTTP/3 failed.
    #[error("HTTP/3 SOCKS5 proxy configuration failed: {0}")]
    Socks5Proxy(#[from] phantom::Socks5ProxyConfigError),
    /// Configuring a CONNECT-UDP (MASQUE) proxy for HTTP/3 failed.
    #[error("HTTP/3 CONNECT-UDP proxy configuration failed: {0}")]
    ConnectUdpProxy(#[from] phantom::ConnectUdpProxyConfigError),
    /// Building the underlying `phantom::Client` failed.
    #[error("building HTTP/3 client failed: {0}")]
    ClientBuild(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// An HTTP/3 request kind or configuration input was invalid.
    #[error("invalid HTTP/3 input: {0}")]
    InvalidInput(String),
    /// Parsing a request URL for `Alt-Svc` routing failed.
    #[error("invalid HTTP/3 request URL for alt_port: {0}")]
    InvalidUrl(#[from] http::uri::InvalidUri),
    /// Parsing a bracketed IPv6 host for `Alt-Svc` routing failed.
    #[error("invalid HTTP/3 IPv6 host for alt_port: {0}")]
    InvalidIpv6Host(#[from] std::net::AddrParseError),
    /// The HTTP/3 request could not be sent, timed out, or failed while reading its body.
    #[error("HTTP/3 request failed ({kind}): {message}")]
    Failed {
        /// `request`, `send`, `timeout`, or `body`.
        kind: String,
        /// What failed.
        message: String,
    },
}
