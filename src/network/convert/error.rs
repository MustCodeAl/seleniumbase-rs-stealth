//! Typed conversion errors between pure wire specs and `phantom-profile` settings.

use phantom::profile::{InvalidHttp2Settings, InvalidRequestTemplate, InvalidTlsSettings};
use thiserror::Error;

/// Why a spec could not be turned into `phantom` profile or transport options.
///
/// The messages name ids and lists, never header values: a value can be a cookie.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConvertError {
    /// Only `h2` and `http/1.1` ALPN identifiers are supported on TCP TLS connections.
    #[error("ALPN protocol `{0}` cannot be announced; this client offers `h2` and `http/1.1`")]
    UnsupportedAlpn(String),
    /// Only `h2` and `http/1.1` ALPS identifiers are supported on TCP TLS connections.
    #[error("ALPS protocol `{0}` cannot be announced; this client offers `h2` and `http/1.1`")]
    UnsupportedAlps(String),
    /// The TLS profile stack does not name this cipher suite.
    #[error("cipher suite {0:#06x} is not supported by phantom-profile")]
    CipherName(u16),
    /// The TLS profile stack does not name this signature algorithm.
    #[error("signature algorithm {0:#06x} is not supported by phantom-profile")]
    SigalgName(u16),
    /// The delegated credential scheme is not supported (RFC 9345 permits ECDSA/ML-DSA schemes).
    #[error("delegated credential scheme {0:#06x} is not supported by phantom-profile")]
    DelegatedCredential(u16),
    /// The TLS profile stack does not name this supported group.
    #[error("supported group {0:#06x} is not supported by phantom-profile")]
    GroupName(u16),
    /// A key share cannot be sent for this group.
    #[error("a key share cannot be sent for group {0:#06x}")]
    KeyShare(u16),
    /// `BoringSSL` writes the TLS 1.3 suites before every other suite, so a list that puts one
    /// after a TLS 1.2 suite cannot be sent.
    #[error("the TLS 1.3 cipher suites must come before every other cipher suite")]
    Tls13SuitesNotFirst,
    /// The offered protocol versions are not one unbroken range.
    #[error("the offered protocol versions {0:?} are not one unbroken range")]
    VersionGap(Vec<u16>),
    /// `BoringSSL` sends this extension whatever the client asks, so a spec without it is a lie.
    #[error("extension {0:#06x} is always sent by BoringSSL and cannot be left out")]
    ExtensionAlwaysSent(u16),
    /// `BoringSSL` would not send this extension with the protocol versions the spec offers.
    #[error("extension {id:#06x} cannot be sent: {reason}")]
    ExtensionVersion {
        /// The extension.
        id: u16,
        /// The version rule that forbids it.
        reason: &'static str,
    },
    /// The spec lists the padding extension, and `BoringSSL` would not write it: it adds padding
    /// only after an extension with an empty body, in a hello without GREASE.
    #[error("padding is written only after an empty extension in a hello without GREASE")]
    PaddingUnavailable,
    /// The spec does not list the padding extension, and `BoringSSL` would write it: the last
    /// extension has an empty body and the hello carries no GREASE.
    #[error("BoringSSL appends padding after an empty last extension in a hello without GREASE")]
    PaddingAppended,
    /// `BoringSSL` drops this group from a hello that offers no TLS 1.3.
    #[error("group {0:#06x} needs TLS 1.3 and the spec offers none")]
    GroupNeedsTls13(u16),
    /// No certificate compressor is available for this RFC 8879 algorithm.
    #[error("certificate compression algorithm {0} is not available")]
    CertCompression(u16),
    /// Standalone RFC 7540 PRIORITY frames are not emitted by `phantom-profile`.
    #[error("standalone HTTP/2 PRIORITY frames are not supported by phantom-profile")]
    UnsupportedPriorityFrames,
    /// A stream id is above 2^31 - 1.
    #[error("stream id {0} does not fit 31 bits")]
    StreamId(u32),
    /// A priority weight is outside 1 to 256.
    #[error("priority weight {0} is outside 1 to 256")]
    Weight(u16),
    /// A header cannot be sent.
    #[error("header `{name}` cannot be sent: {reason}")]
    Header {
        /// The header name.
        name: String,
        /// Why it was refused.
        reason: &'static str,
    },
    /// `phantom-profile` TLS validation refused the resulting settings.
    #[error("invalid phantom TLS profile: {0}")]
    InvalidTlsProfile(#[from] InvalidTlsSettings),
    /// `phantom-profile` HTTP/2 validation refused the resulting settings.
    #[error("invalid phantom HTTP/2 profile: {0}")]
    InvalidHttp2Profile(#[from] InvalidHttp2Settings),
    /// `phantom-profile` request-template validation refused the resulting template.
    #[error("invalid phantom request template: {0}")]
    InvalidRequestTemplate(#[from] InvalidRequestTemplate),
}
