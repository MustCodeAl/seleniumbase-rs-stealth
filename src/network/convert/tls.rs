//! TLS wire-spec validation and conversion into `rama::tls::client::TlsClientConfig`
//! via `rama::tls::boring::client::BoringClientConfigExt`.

use rama::net::tls::ApplicationProtocol;
use rama::tls::boring::client::BoringClientConfigExt;
use rama::tls::boring::client::ech::EchGrease;
use rama::tls::boring::core::ssl::UnknownValues;
use rama::tls::client::TlsClientConfig;
use rama::tls::{
    CertificateCompressionAlgorithm, CipherSuite, ExtensionId, ProtocolVersion, SignatureScheme,
    SupportedGroup,
};

use super::error::ConvertError;
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::ids::{
    ALPN_H2, ALPN_HTTP_1_1, BORINGSSL_TLS13_ONLY_EXTENSIONS, TLS13_CIPHERS,
};
use crate::network::spec::tls_spec::{TLS_1_0, TLS_1_3, TlsSpec};

const TLS_1_1: u16 = 0x0302;
const TLS_1_2: u16 = 0x0303;

const ALWAYS_SENT_EXTENSIONS: [u16; 2] = [ext_id::SUPPORTED_GROUPS, ext_id::SIGNATURE_ALGORITHMS];
const TLS12_ALWAYS_SENT_EXTENSIONS: [u16; 3] = [
    ext_id::EC_POINT_FORMATS,
    ext_id::EXTENDED_MASTER_SECRET,
    ext_id::RENEGOTIATION_INFO,
];
const TLS12_ONLY_EXTENSIONS: [u16; 4] = [
    ext_id::EC_POINT_FORMATS,
    ext_id::EXTENDED_MASTER_SECRET,
    ext_id::RENEGOTIATION_INFO,
    ext_id::SESSION_TICKET,
];
const TLS13_ALWAYS_SENT_EXTENSIONS: [u16; 3] = [
    ext_id::SUPPORTED_VERSIONS,
    ext_id::PSK_KEY_EXCHANGE_MODES,
    ext_id::KEY_SHARE,
];
const POST_QUANTUM_GROUPS: [u16; 2] = [0x11EC, 0x6399];

fn map_version(code: u16) -> Result<ProtocolVersion, ConvertError> {
    match code {
        TLS_1_0 => Ok(ProtocolVersion::TLSv1_0),
        TLS_1_1 => Ok(ProtocolVersion::TLSv1_1),
        TLS_1_2 => Ok(ProtocolVersion::TLSv1_2),
        TLS_1_3 => Ok(ProtocolVersion::TLSv1_3),
        other => Err(ConvertError::UnsupportedVersion(other)),
    }
}

fn version_range(spec: &TlsSpec) -> Result<(ProtocolVersion, ProtocolVersion), ConvertError> {
    if spec.supported_versions.is_empty() {
        return Ok((ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2));
    }
    let mut versions = spec.supported_versions.clone();
    versions.sort_unstable_by(|left, right| right.cmp(left));
    let unbroken = versions
        .windows(2)
        .all(|pair| matches!(pair, [high, low] if high - low == 1));
    if !unbroken {
        return Err(ConvertError::VersionGap(spec.supported_versions.clone()));
    }
    let max = versions
        .first()
        .copied()
        .map(map_version)
        .transpose()?
        .unwrap_or(ProtocolVersion::TLSv1_2);
    let min = versions
        .last()
        .copied()
        .map(map_version)
        .transpose()?
        .unwrap_or(ProtocolVersion::TLSv1_2);
    Ok((min, max))
}

#[derive(Clone, Copy)]
enum AlpnContext {
    Alpn,
    Alps,
}

fn map_alpn(name: &str, ctx: AlpnContext) -> Result<ApplicationProtocol, ConvertError> {
    match name {
        ALPN_H2 => Ok(ApplicationProtocol::HTTP_2),
        ALPN_HTTP_1_1 => Ok(ApplicationProtocol::HTTP_11),
        other => match ctx {
            AlpnContext::Alps => Err(ConvertError::UnsupportedAlps(other.to_owned())),
            AlpnContext::Alpn => Err(ConvertError::UnsupportedAlpn(other.to_owned())),
        },
    }
}

fn map_cert_compression(id: u16) -> Result<CertificateCompressionAlgorithm, ConvertError> {
    match id {
        1 => Ok(CertificateCompressionAlgorithm::Zlib),
        2 => Ok(CertificateCompressionAlgorithm::Brotli),
        3 => Ok(CertificateCompressionAlgorithm::Zstd),
        other => Err(ConvertError::CertCompression(other)),
    }
}

/// Validates stack-level BoringSSL constraints before constructing a `TlsClientConfig`.
///
/// # Errors
///
/// Returns the first [`ConvertError`] violated by `spec`.
pub fn check_emittable(spec: &TlsSpec) -> Result<(), ConvertError> {
    let (min, max) = version_range(spec)?;
    let offers_tls13 = max == ProtocolVersion::TLSv1_3;
    let offers_legacy = min != ProtocolVersion::TLSv1_3;

    let mut seen_non_tls13 = false;
    for &suite in &spec.cipher_suites {
        let is_tls13 = TLS13_CIPHERS.contains(&suite);
        if is_tls13 && seen_non_tls13 {
            return Err(ConvertError::Tls13SuitesNotFirst);
        }
        if !is_tls13 {
            seen_non_tls13 = true;
        }
    }

    for &required in &ALWAYS_SENT_EXTENSIONS {
        if !spec.extensions.contains(&required) {
            return Err(ConvertError::ExtensionAlwaysSent(required));
        }
    }

    if offers_legacy {
        for &required in &TLS12_ALWAYS_SENT_EXTENSIONS {
            if !spec.extensions.contains(&required) {
                return Err(ConvertError::ExtensionAlwaysSent(required));
            }
        }
    } else {
        for &ext in &TLS12_ONLY_EXTENSIONS {
            if spec.extensions.contains(&ext) {
                return Err(ConvertError::ExtensionVersion {
                    id: ext,
                    reason: "extension requires TLS 1.2 or lower",
                });
            }
        }
    }

    if offers_tls13 {
        for &required in &TLS13_ALWAYS_SENT_EXTENSIONS {
            if !spec.extensions.contains(&required) {
                return Err(ConvertError::ExtensionAlwaysSent(required));
            }
        }
    } else {
        for &ext in &spec.extensions {
            if BORINGSSL_TLS13_ONLY_EXTENSIONS.contains(&ext) {
                return Err(ConvertError::ExtensionVersion {
                    id: ext,
                    reason: "extension requires TLS 1.3",
                });
            }
        }
        for &group in &spec.supported_groups {
            if POST_QUANTUM_GROUPS.contains(&group) {
                return Err(ConvertError::GroupNeedsTls13(group));
            }
        }
    }

    for alpn in &spec.alpn {
        let _ = map_alpn(alpn, AlpnContext::Alpn)?;
    }
    if let Some(alps) = &spec.alps {
        let alps_id = if alps.new_codepoint {
            ext_id::ALPS
        } else {
            ext_id::ALPS_OLD
        };
        if !offers_tls13 {
            return Err(ConvertError::ExtensionVersion {
                id: alps_id,
                reason: "ALPS requires TLS 1.3",
            });
        }
        if spec.alpn.is_empty() {
            return Err(ConvertError::ExtensionVersion {
                id: alps_id,
                reason: "ALPS requires a non-empty ALPN list",
            });
        }
        for proto in &alps.protocols {
            let _ = map_alpn(proto, AlpnContext::Alps)?;
        }
    }
    for &alg in &spec.cert_compression {
        let _ = map_cert_compression(alg)?;
    }

    Ok(())
}

fn apply_tls_lists(cfg: &mut TlsClientConfig, spec: &TlsSpec) {
    if !spec.cipher_suites.is_empty() {
        cfg.set_cipher_suites(
            spec.cipher_suites
                .iter()
                .copied()
                .map(CipherSuite::from)
                .collect(),
        );
    }
    if !spec.supported_groups.is_empty() {
        cfg.set_supported_groups(
            spec.supported_groups
                .iter()
                .copied()
                .map(SupportedGroup::from)
                .collect(),
        );
    }
    if !spec.key_share_groups.is_empty() {
        cfg.set_key_shares(
            spec.key_share_groups
                .iter()
                .copied()
                .map(SupportedGroup::from)
                .collect(),
        );
    }
    if !spec.signature_algorithms.is_empty() {
        cfg.set_signature_schemes(
            spec.signature_algorithms
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .collect(),
        );
    }
    if !spec.extensions.is_empty() && !spec.permute_extensions {
        cfg.set_extension_order(
            spec.extensions
                .iter()
                .copied()
                .map(ExtensionId::from)
                .collect(),
        );
    }
}

fn apply_optional_extensions(cfg: &mut TlsClientConfig, spec: &TlsSpec) {
    if !spec.delegated_credentials.is_empty() {
        cfg.set_delegated_credentials(
            spec.delegated_credentials
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .collect(),
        );
    }
    if let Some(limit) = spec.record_size_limit {
        cfg.set_record_size_limit(limit);
    }

    let has_ext = |id: u16| spec.extensions.contains(&id);
    cfg.set_ocsp_stapling(has_ext(ext_id::STATUS_REQUEST));
    cfg.set_signed_cert_timestamps(has_ext(ext_id::SIGNED_CERT_TIMESTAMP));
    cfg.set_tls12_session_tickets(has_ext(ext_id::SESSION_TICKET));
    if has_ext(ext_id::ENCRYPTED_CLIENT_HELLO) {
        cfg.set_encrypted_client_hello(true);
        cfg.set_ech_grease(EchGrease::Native);
    } else {
        cfg.set_encrypted_client_hello(false);
    }
}

/// Converts a pure [`TlsSpec`] into a `rama` [`TlsClientConfig`] via [`BoringClientConfigExt`].
///
/// # Errors
///
/// Returns [`ConvertError`] when `spec` violates a BoringSSL version or protocol constraint.
pub(crate) fn tls_client_config(spec: &TlsSpec) -> Result<TlsClientConfig, ConvertError> {
    check_emittable(spec)?;

    let (min_version, max_version) = version_range(spec)?;

    let mut cfg = TlsClientConfig::new()
        .with_min_version(min_version)
        .with_max_version(max_version)
        .with_grease(spec.grease)
        .with_permute_extensions(spec.permute_extensions)
        .with_unknown_values(UnknownValues::Preserve);

    apply_tls_lists(&mut cfg, spec);

    if !spec.alpn.is_empty() {
        let protocols = spec
            .alpn
            .iter()
            .map(|name| map_alpn(name, AlpnContext::Alpn))
            .collect::<Result<Vec<_>, _>>()?;
        cfg.set_alpn(protocols.into_iter().collect());
    }
    if let Some(alps) = &spec.alps {
        let protocols = alps
            .protocols
            .iter()
            .map(|name| map_alpn(name, AlpnContext::Alps))
            .collect::<Result<Vec<_>, _>>()?;
        cfg.set_alps(protocols, alps.new_codepoint);
    }
    if !spec.cert_compression.is_empty() {
        let algs = spec
            .cert_compression
            .iter()
            .copied()
            .map(map_cert_compression)
            .collect::<Result<Vec<_>, _>>()?;
        cfg.set_cert_compression(algs);
    }

    apply_optional_extensions(&mut cfg, spec);

    Ok(cfg)
}
