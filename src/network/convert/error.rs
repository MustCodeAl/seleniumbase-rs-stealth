//! Typed conversion errors between pure wire specs and `rama` transport settings.

use thiserror::Error;

/// Why a spec could not be turned into `rama` TLS, HTTP/2, or header settings.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConvertError {
    /// An ALPN protocol name is empty or unsupported.
    #[error("ALPN protocol `{0}` cannot be announced")]
    UnsupportedAlpn(String),
    /// An ALPS protocol name is empty or unsupported.
    #[error("ALPS protocol `{0}` cannot be announced")]
    UnsupportedAlps(String),
    /// The TLS stack does not support this protocol version code.
    #[error("TLS protocol version {0:#06x} is not supported by BoringSSL")]
    UnsupportedVersion(u16),
    /// `BoringSSL` writes TLS 1.3 suites before TLS 1.2 suites.
    #[error("the TLS 1.3 cipher suites must come before every other cipher suite")]
    Tls13SuitesNotFirst,
    /// The offered protocol versions are not one unbroken range.
    #[error("the offered protocol versions {0:?} are not one unbroken range")]
    VersionGap(Vec<u16>),
    /// `BoringSSL` sends this extension unconditionally.
    #[error("extension {0:#06x} is always sent by BoringSSL and cannot be left out")]
    ExtensionAlwaysSent(u16),
    /// `BoringSSL` will not emit this extension for the configured protocol versions.
    #[error("extension {id:#06x} cannot be sent: {reason}")]
    ExtensionVersion {
        /// The extension identifier.
        id: u16,
        /// The version rule that forbids it.
        reason: &'static str,
    },
    /// `BoringSSL` drops this group from a hello that offers no TLS 1.3.
    #[error("group {0:#06x} needs TLS 1.3 and the spec offers none")]
    GroupNeedsTls13(u16),
    /// No certificate compressor is available for this RFC 8879 algorithm.
    #[error("certificate compression algorithm {0} is not available")]
    CertCompression(u16),
    /// A stream id is above 2^31 - 1 or zero where non-zero is required.
    #[error("stream id {0} is invalid (must fit in 31 bits)")]
    StreamId(u32),
    /// A priority weight is outside 1..=256.
    #[error("priority weight {0} is outside 1 to 256")]
    Weight(u16),
    /// A header name or value cannot be encoded for the wire.
    #[error("header `{name}` cannot be sent: {reason}")]
    Header {
        /// The header name.
        name: String,
        /// Why it was refused.
        reason: &'static str,
    },
    /// An egress proxy route could not be converted into a `rama` proxy address.
    #[error("invalid egress proxy route: {0}")]
    InvalidProxy(String),
}
