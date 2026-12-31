//! Typed errors for [`HttpSession`](super::HttpSession) (credential- and URL-redacted).

use crate::network::proxy::redact::RedactedUrl;
use crate::network::wire::WireFormatError;
use crate::session::passport::identity::IdentityError;
use seleniumbase_rs::error::SeleniumBaseError;

/// Why an [`HttpSession`](super::HttpSession) could not be made or a request failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HttpError {
    /// The measured browser could not be turned into a client.
    #[error(transparent)]
    WireFormat(WireFormatError),
    /// The browser major version does not match the measured wire profile.
    #[error(
        "the browser is Chrome {browser}, but the measured TLS and HTTP/2 are Chrome {measured}; run the capture tools again"
    )]
    VersionMismatch {
        /// Major version claimed by the browser or identity.
        browser: u32,
        /// Major version measured on the wire.
        measured: u32,
    },
    /// Identity validation failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Browser uses a browser-wide proxy without matching egress configured.
    #[error(
        "the page's browser leaves through the proxy {proxy}, which a page does not show; pass the egress it really leaves through, or say with HttpSessionOptions::browser_proxy_exits_directly that it leaves directly"
    )]
    BrowserProxy {
        /// Proxy URL without credentials.
        proxy: String,
    },
    /// A header owned by the browser profile was manually set.
    #[error("the header `{0}` belongs to the browser profile and cannot be set on a request")]
    ReservedHeader(String),
    /// Invalid header name/value or too many headers.
    #[error("the header `{0}` is not valid")]
    InvalidHeader(String),
    /// HTTP method not allowed.
    #[error("the method `{0}` is not allowed")]
    ForbiddenMethod(String),
    /// Invalid request URL.
    #[error("the URL cannot be requested: {reason}")]
    Url {
        /// Why the URL was rejected.
        reason: &'static str,
    },
    /// Redirect limit exceeded.
    #[error("more than {0} redirects")]
    TooManyRedirects(usize),
    /// Redirect destination refused by [`NetworkAccess`](crate::network::NetworkAccess).
    #[error("the redirect to {url} was refused: {reason}")]
    RedirectRefused {
        /// Redacted redirect target.
        url: RedactedUrl,
        /// Why it was refused.
        reason: &'static str,
    },
    /// Response body exceeded configured limit.
    #[error("the response body is larger than {0} bytes")]
    BodyTooLarge(usize),
    /// Request body exceeded configured limit.
    #[error("the request body is larger than {0} bytes")]
    RequestTooLarge(usize),
    /// Transport/network failure (redacted).
    #[error("the request to {url} failed: {kind}")]
    Request {
        /// Destination address with userinfo, fragment, and sensitive query parameters stripped.
        url: RedactedUrl,
        /// Short failure category without credentials or raw body text.
        kind: &'static str,
    },
    /// HTTP client configuration failure.
    #[error("the HTTP client could not be set up: {kind}")]
    Client {
        /// Which part was refused.
        kind: &'static str,
    },
    /// Invalid session option.
    #[error("invalid HTTP options: {0}")]
    Options(&'static str),
    /// Body was not valid UTF-8.
    #[error("the body is not UTF-8 text")]
    NotUtf8,
    /// Body failed JSON deserialization.
    #[error("the body is not the JSON that was asked for: {kind}")]
    Json {
        /// Short JSON error category.
        kind: &'static str,
    },
    /// Browser/CDP error.
    #[error(transparent)]
    Browser(#[from] SeleniumBaseError),
}

impl From<WireFormatError> for HttpError {
    fn from(error: WireFormatError) -> Self {
        match error {
            WireFormatError::VersionMismatch { browser, measured } => {
                Self::VersionMismatch { browser, measured }
            }
            other => Self::WireFormat(other),
        }
    }
}
