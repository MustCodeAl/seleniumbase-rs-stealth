//! Wire-ID mapping tables and protocol constants shared by TLS conversion.

use phantom::profile::{
    CertificateCompression, ClientHelloExtension, NamedGroup, SignatureScheme, TlsVersion,
};

use super::error::ConvertError;
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::tls_spec::{TLS_1_0, TLS_1_3};

/// TLS 1.1 on the wire.
const TLS_1_1: u16 = 0x0302;
/// TLS 1.2 on the wire.
pub(super) const TLS_1_2: u16 = 0x0303;
/// RFC 8879 id of zlib certificate compression.
pub(super) const CERT_COMPRESSION_ZLIB: u16 = 1;
/// RFC 8879 id of brotli certificate compression.
pub(super) const CERT_COMPRESSION_BROTLI: u16 = 2;
/// RFC 8879 id of zstd certificate compression.
pub(super) const CERT_COMPRESSION_ZSTD: u16 = 3;
/// Default per-origin TCP TLS session ticket cache capacity when tickets are enabled.
pub(super) const DEFAULT_SESSION_TICKETS: u8 = 2;

/// Every configurable extension `phantom-profile` can pin in `ClientHelloExtensionOrder::Fixed`.
pub(super) const CONFIGURABLE_EXTENSIONS: [(u16, ClientHelloExtension); 22] = [
    (ext_id::SERVER_NAME, ClientHelloExtension::ServerName),
    (ext_id::STATUS_REQUEST, ClientHelloExtension::StatusRequest),
    (
        ext_id::SUPPORTED_GROUPS,
        ClientHelloExtension::SupportedGroups,
    ),
    (
        ext_id::EC_POINT_FORMATS,
        ClientHelloExtension::EcPointFormats,
    ),
    (
        ext_id::SIGNATURE_ALGORITHMS,
        ClientHelloExtension::SignatureAlgorithms,
    ),
    (ext_id::ALPN, ClientHelloExtension::Alpn),
    (
        ext_id::SIGNED_CERT_TIMESTAMP,
        ClientHelloExtension::SignedCertificateTimestamp,
    ),
    (
        ext_id::EXTENDED_MASTER_SECRET,
        ClientHelloExtension::ExtendedMasterSecret,
    ),
    (
        ext_id::COMPRESS_CERTIFICATE,
        ClientHelloExtension::CertificateCompression,
    ),
    (
        ext_id::RECORD_SIZE_LIMIT,
        ClientHelloExtension::RecordSizeLimit,
    ),
    (
        ext_id::DELEGATED_CREDENTIAL,
        ClientHelloExtension::DelegatedCredential,
    ),
    (ext_id::SESSION_TICKET, ClientHelloExtension::SessionTicket),
    (ext_id::EARLY_DATA, ClientHelloExtension::EarlyData),
    (
        ext_id::SUPPORTED_VERSIONS,
        ClientHelloExtension::SupportedVersions,
    ),
    (
        ext_id::PSK_KEY_EXCHANGE_MODES,
        ClientHelloExtension::PskKeyExchangeModes,
    ),
    (ext_id::KEY_SHARE, ClientHelloExtension::KeyShare),
    (0x0039, ClientHelloExtension::QuicTransportParameters),
    (
        ext_id::ALPS_OLD,
        ClientHelloExtension::ApplicationSettingsLegacy,
    ),
    (ext_id::ALPS, ClientHelloExtension::ApplicationSettings),
    (ext_id::TRUST_ANCHORS, ClientHelloExtension::TrustAnchors),
    (
        ext_id::ENCRYPTED_CLIENT_HELLO,
        ClientHelloExtension::EncryptedClientHello,
    ),
    (
        ext_id::RENEGOTIATION_INFO,
        ClientHelloExtension::RenegotiationInfo,
    ),
];

/// The post-quantum groups `BoringSSL` drops from a hello that offers no TLS 1.3, because they
/// only exist in TLS 1.3 key shares.
pub(super) const POST_QUANTUM_GROUPS: [u16; 1] = [0x11EC];

/// Maps a wire TLS protocol version to `phantom-profile`'s [`TlsVersion`].
pub(super) const fn tls_version(version: u16) -> Option<TlsVersion> {
    match version {
        TLS_1_0 => Some(TlsVersion::Tls10),
        TLS_1_1 => Some(TlsVersion::Tls11),
        TLS_1_2 => Some(TlsVersion::Tls12),
        TLS_1_3 => Some(TlsVersion::Tls13),
        _ => None,
    }
}

/// Maps a supported group wire id to `phantom-profile`'s [`NamedGroup`].
pub(crate) const fn named_group(id: u16) -> Option<NamedGroup> {
    match id {
        0x11EC => Some(NamedGroup::X25519MlKem768),
        0x001D => Some(NamedGroup::X25519),
        0x0017 => Some(NamedGroup::Secp256r1),
        0x0018 => Some(NamedGroup::Secp384r1),
        0x0019 => Some(NamedGroup::Secp521r1),
        0x0100 => Some(NamedGroup::Ffdhe2048),
        0x0101 => Some(NamedGroup::Ffdhe3072),
        _ => None,
    }
}

/// Maps a signature scheme wire id to `phantom-profile`'s [`SignatureScheme`].
pub(crate) const fn signature_scheme(id: u16) -> Option<SignatureScheme> {
    match id {
        0x0904 => Some(SignatureScheme::MlDsa44),
        0x0905 => Some(SignatureScheme::MlDsa65),
        0x0906 => Some(SignatureScheme::MlDsa87),
        0x0403 => Some(SignatureScheme::EcdsaSecp256r1Sha256),
        0x0804 => Some(SignatureScheme::RsaPssRsaeSha256),
        0x0401 => Some(SignatureScheme::RsaPkcs1Sha256),
        0x0503 => Some(SignatureScheme::EcdsaSecp384r1Sha384),
        0x0603 => Some(SignatureScheme::EcdsaSecp521r1Sha512),
        0x0805 => Some(SignatureScheme::RsaPssRsaeSha384),
        0x0501 => Some(SignatureScheme::RsaPkcs1Sha384),
        0x0806 => Some(SignatureScheme::RsaPssRsaeSha512),
        0x0601 => Some(SignatureScheme::RsaPkcs1Sha512),
        0x0203 => Some(SignatureScheme::EcdsaSha1),
        0x0201 => Some(SignatureScheme::RsaPkcs1Sha1),
        _ => None,
    }
}

/// Maps a delegated-credential signature scheme wire id (ECDSA / ML-DSA only per RFC 9345).
pub(super) const fn delegated_credential_scheme(id: u16) -> Option<SignatureScheme> {
    match id {
        0x0904 => Some(SignatureScheme::MlDsa44),
        0x0905 => Some(SignatureScheme::MlDsa65),
        0x0906 => Some(SignatureScheme::MlDsa87),
        0x0403 => Some(SignatureScheme::EcdsaSecp256r1Sha256),
        0x0503 => Some(SignatureScheme::EcdsaSecp384r1Sha384),
        0x0603 => Some(SignatureScheme::EcdsaSecp521r1Sha512),
        0x0203 => Some(SignatureScheme::EcdsaSha1),
        _ => None,
    }
}

/// Maps an RFC 8879 certificate compression id to [`CertificateCompression`].
pub(super) const fn cert_compression(
    algorithm: u16,
) -> Result<CertificateCompression, ConvertError> {
    match algorithm {
        CERT_COMPRESSION_ZLIB => Ok(CertificateCompression::Zlib),
        CERT_COMPRESSION_BROTLI => Ok(CertificateCompression::Brotli),
        CERT_COMPRESSION_ZSTD => Ok(CertificateCompression::Zstd),
        other => Err(ConvertError::CertCompression(other)),
    }
}

/// Maps a TLS extension wire id to `phantom-profile`'s [`ClientHelloExtension`].
pub(super) fn client_hello_extension(id: u16) -> Option<ClientHelloExtension> {
    CONFIGURABLE_EXTENSIONS
        .iter()
        .find(|&&(wire, _)| wire == id)
        .map(|&(_, ext)| ext)
}
