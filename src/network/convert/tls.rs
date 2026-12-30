//! TLS wire-spec validation and conversion into `phantom-profile` [`TlsSettings`].

use phantom::profile::{
    AlpsSettings, CipherSuite, ClientHelloExtension, ClientHelloExtensionOrder, EchGreaseSettings,
    EchSettings, SessionTicketOrder, SessionTickets, TlsSettings, TlsVersion, TlsVersionRange,
};

use super::error::ConvertError;
use super::tables::{
    CONFIGURABLE_EXTENSIONS, DEFAULT_SESSION_TICKETS, POST_QUANTUM_GROUPS, TLS_1_2,
    cert_compression, client_hello_extension, delegated_credential_scheme, named_group,
    signature_scheme, tls_version,
};
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::ids::{
    ALPN_H2, ALPN_HTTP_1_1, BORINGSSL_ALWAYS_SENT_EXTENSIONS, BORINGSSL_KEY_SHARE_GROUPS,
    BORINGSSL_LEGACY_ONLY_EXTENSIONS, BORINGSSL_TLS13_ONLY_EXTENSIONS, TLS13_CIPHERS,
};
use crate::network::spec::tls_spec::{TLS_1_3, TlsSpec};

/// The oldest and newest protocol version the spec offers.
///
/// A spec without `supported_versions` offers TLS 1.2 only.
fn version_range(spec: &TlsSpec) -> Result<(u16, u16), ConvertError> {
    let mut versions = spec.supported_versions.clone();
    versions.sort_unstable_by(|left, right| right.cmp(left));
    let unbroken = versions
        .windows(2)
        .all(|pair| matches!(pair, [high, low] if high - low == 1));
    if !unbroken {
        return Err(ConvertError::VersionGap(spec.supported_versions.clone()));
    }
    match (versions.first(), versions.last()) {
        (Some(&max), Some(&min)) => Ok((min, max)),
        _ => Ok((TLS_1_2, TLS_1_2)),
    }
}

/// Checks an ALPN protocol name supported on TCP TLS connections.
fn check_alpn(name: &str) -> Result<Box<[u8]>, ConvertError> {
    match name {
        ALPN_H2 | ALPN_HTTP_1_1 => Ok(Box::from(name.as_bytes())),
        other => Err(ConvertError::UnsupportedAlpn(other.to_owned())),
    }
}

/// Checks an ALPS protocol name supported on TCP TLS connections.
fn check_alps(name: &str) -> Result<Box<[u8]>, ConvertError> {
    match name {
        ALPN_H2 | ALPN_HTTP_1_1 => Ok(Box::from(name.as_bytes())),
        other => Err(ConvertError::UnsupportedAlps(other.to_owned())),
    }
}

/// Checks the rules of this client stack that the spec's own check cannot know.
///
/// # Errors
///
/// Returns the first [`ConvertError`] found: an unsupported ALPN/ALPS protocol, a TLS 1.3
/// suite after a TLS 1.2 suite, padding `BoringSSL` would not write or would add, a key share for
/// a group it cannot send one for, versions with a gap, an extension `BoringSSL` always sends but
/// the spec leaves out, an extension that needs a protocol version the spec does not offer, a
/// post-quantum group without TLS 1.3, an unsupported delegated credential scheme, or a
/// certificate compression algorithm with no compressor.
pub fn check_emittable(spec: &TlsSpec) -> Result<(), ConvertError> {
    for name in &spec.alpn {
        check_alpn(name)?;
    }
    if let Some(alps) = &spec.alps {
        for name in &alps.protocols {
            check_alps(name)?;
        }
    }
    check_cipher_order(spec)?;
    check_padding(spec)?;
    if let Some(&group) = spec
        .key_share_groups
        .iter()
        .find(|group| !BORINGSSL_KEY_SHARE_GROUPS.contains(group))
    {
        return Err(ConvertError::KeyShare(group));
    }
    let (min, max) = version_range(spec)?;
    check_extension_versions(spec, min, max)?;
    if max < TLS_1_3
        && let Some(&group) = spec
            .supported_groups
            .iter()
            .find(|group| POST_QUANTUM_GROUPS.contains(group))
    {
        return Err(ConvertError::GroupNeedsTls13(group));
    }
    for &id in &spec.delegated_credentials {
        if delegated_credential_scheme(id).is_none() {
            return Err(ConvertError::DelegatedCredential(id));
        }
    }
    spec.cert_compression
        .iter()
        .try_for_each(|&algorithm| cert_compression(algorithm).map(drop))
}

/// Checks that a non-permuting spec does not request the padding extension directly: `BoringSSL`
/// (`phantom-btls`) emits padding automatically only when the encoded `ClientHello` falls in
/// `256..512` bytes, never on demand.
fn check_padding(spec: &TlsSpec) -> Result<(), ConvertError> {
    if !spec.permute_extensions && spec.has_extension(ext_id::PADDING) {
        return Err(ConvertError::PaddingUnavailable);
    }
    Ok(())
}

/// Checks that the TLS 1.3 suites, which `BoringSSL` always writes first, come first.
fn check_cipher_order(spec: &TlsSpec) -> Result<(), ConvertError> {
    let first_other = spec
        .cipher_suites
        .iter()
        .position(|id| !TLS13_CIPHERS.contains(id));
    let late_tls13 = first_other.is_some_and(|start| {
        spec.cipher_suites
            .iter()
            .skip(start)
            .any(|id| TLS13_CIPHERS.contains(id))
    });
    if late_tls13 {
        return Err(ConvertError::Tls13SuitesNotFirst);
    }
    Ok(())
}

/// Checks the extensions that depend on the protocol versions offered.
fn check_extension_versions(spec: &TlsSpec, min: u16, max: u16) -> Result<(), ConvertError> {
    for &id in BORINGSSL_ALWAYS_SENT_EXTENSIONS {
        if !spec.has_extension(id) {
            return Err(ConvertError::ExtensionAlwaysSent(id));
        }
    }
    let rules = [
        (
            BORINGSSL_LEGACY_ONLY_EXTENSIONS,
            min < TLS_1_3,
            "BoringSSL sends it only when TLS 1.2 or older is offered",
        ),
        (
            BORINGSSL_TLS13_ONLY_EXTENSIONS,
            max >= TLS_1_3,
            "BoringSSL sends it only when TLS 1.3 is offered",
        ),
    ];
    for (ids, sent, reason) in rules {
        for &id in ids {
            match (sent, spec.has_extension(id)) {
                (true, false) => return Err(ConvertError::ExtensionAlwaysSent(id)),
                (false, true) => return Err(ConvertError::ExtensionVersion { id, reason }),
                _ => {}
            }
        }
    }
    if min >= TLS_1_3 && spec.session_ticket() {
        return Err(ConvertError::ExtensionVersion {
            id: ext_id::SESSION_TICKET,
            reason: "the TLS 1.2 session ticket extension is not sent in a TLS 1.3-only hello",
        });
    }
    if spec.alps.is_some() && (max < TLS_1_3 || spec.alpn.is_empty()) {
        return Err(ConvertError::ExtensionVersion {
            id: ext_id::ALPS,
            reason: "ALPS needs TLS 1.3 and an ALPN list",
        });
    }
    Ok(())
}

/// The extension order to pin: configurable extensions the spec does not list come first, so the
/// handlers `BoringSSL` visits last are the spec's own in wire order.
fn pinned_order(spec: &TlsSpec) -> Vec<ClientHelloExtension> {
    let mut order = Vec::with_capacity(CONFIGURABLE_EXTENSIONS.len());
    for &(id, ext) in &CONFIGURABLE_EXTENSIONS {
        if !spec.extensions.contains(&id) {
            order.push(ext);
        }
    }
    for &id in &spec.extensions {
        if let Some(ext) = client_hello_extension(id)
            && !order.contains(&ext)
        {
            order.push(ext);
        }
    }
    order
}

/// TLS 1.3-only extension fields resolved for [`tls_settings`].
struct Tls13Fields {
    key_shares: Vec<phantom::profile::NamedGroup>,
    delegated_credential_schemes: Vec<phantom::profile::SignatureScheme>,
    certificate_compression: Vec<phantom::profile::CertificateCompression>,
    alps: Option<AlpsSettings>,
    ech: EchSettings,
}

/// Resolves TLS 1.3-only fields from `spec`, returning empty/disabled values when TLS 1.3 is not
/// offered.
fn tls13_fields(spec: &TlsSpec, offers_tls13: bool) -> Result<Tls13Fields, ConvertError> {
    if !offers_tls13 {
        return Ok(Tls13Fields {
            key_shares: Vec::new(),
            delegated_credential_schemes: Vec::new(),
            certificate_compression: Vec::new(),
            alps: None,
            ech: EchSettings::Disabled,
        });
    }
    let key_shares = spec
        .key_share_groups
        .iter()
        .map(|&id| named_group(id).ok_or(ConvertError::KeyShare(id)))
        .collect::<Result<Vec<_>, _>>()?;
    let delegated_credential_schemes = spec
        .delegated_credentials
        .iter()
        .map(|&id| delegated_credential_scheme(id).ok_or(ConvertError::DelegatedCredential(id)))
        .collect::<Result<Vec<_>, _>>()?;
    let certificate_compression = spec
        .cert_compression
        .iter()
        .map(|&alg| cert_compression(alg))
        .collect::<Result<Vec<_>, _>>()?;
    let alps = match &spec.alps {
        Some(alps) => {
            let first = alps
                .protocols
                .first()
                .ok_or_else(|| ConvertError::UnsupportedAlps(String::new()))?;
            Some(AlpsSettings {
                protocol: check_alps(first)?,
                settings: Box::default(),
                use_new_codepoint: alps.new_codepoint,
            })
        }
        None => None,
    };
    let ech = if spec.ech_grease() {
        EchSettings::Grease(EchGreaseSettings::backend_default())
    } else {
        EchSettings::Disabled
    };
    Ok(Tls13Fields {
        key_shares,
        delegated_credential_schemes,
        certificate_compression,
        alps,
        ech,
    })
}

/// Turns a [`TlsSpec`] into `phantom-profile` [`TlsSettings`].
///
/// The spec is first checked with [`check_emittable`]. When the spec does not permute its
/// extensions the order of `spec.extensions` is pinned; when it does, `BoringSSL` shuffles them on
/// every connection, as Chrome does.
///
/// # Errors
///
/// Returns a [`ConvertError`] when the spec cannot be emitted by this client stack.
pub fn tls_settings(spec: &TlsSpec) -> Result<TlsSettings, ConvertError> {
    check_emittable(spec)?;
    let (min, max) = version_range(spec)?;
    let min_ver = tls_version(min).ok_or_else(|| ConvertError::VersionGap(vec![min]))?;
    let max_ver = tls_version(max).ok_or_else(|| ConvertError::VersionGap(vec![max]))?;
    let versions = TlsVersionRange::new(min_ver, max_ver)?;

    let cipher_suites = spec
        .cipher_suites
        .iter()
        .map(|&id| CipherSuite::from_iana_id(id).ok_or(ConvertError::CipherName(id)))
        .collect::<Result<Vec<_>, _>>()?;
    let groups = spec
        .supported_groups
        .iter()
        .map(|&id| named_group(id).ok_or(ConvertError::GroupName(id)))
        .collect::<Result<Vec<_>, _>>()?;
    let signature_schemes = spec
        .signature_algorithms
        .iter()
        .map(|&id| signature_scheme(id).ok_or(ConvertError::SigalgName(id)))
        .collect::<Result<Vec<_>, _>>()?;
    let alpn_protocols = spec
        .alpn
        .iter()
        .map(|name| check_alpn(name))
        .collect::<Result<Vec<_>, _>>()?;

    let tls13 = tls13_fields(spec, max_ver >= TlsVersion::Tls13)?;
    let session_tickets = if spec.session_ticket() {
        SessionTickets::enabled(DEFAULT_SESSION_TICKETS)?
    } else {
        SessionTickets::disabled()
    };
    let extension_order = if spec.permute_extensions {
        ClientHelloExtensionOrder::Permuted
    } else {
        ClientHelloExtensionOrder::Fixed(pinned_order(spec))
    };

    let settings = TlsSettings {
        versions,
        cipher_suites,
        groups,
        key_shares: tls13.key_shares,
        signature_schemes,
        delegated_credential_schemes: tls13.delegated_credential_schemes,
        alpn_protocols,
        alps: tls13.alps,
        certificate_compression: tls13.certificate_compression,
        session_tickets,
        session_ticket_order: SessionTicketOrder::NewestFirst,
        session_ticket_extension_when_resuming: true,
        tcp_early_data: false,
        record_size_limit: spec.record_size_limit,
        tls12_extensions_in_tls13_client_hello: false,
        requested_trust_anchor_ids: None,
        grease: spec.grease,
        grease_signature_algorithms: false,
        extension_order,
        ech: tls13.ech,
        request_ocsp_staple: spec.ocsp_stapling(),
        request_signed_certificate_timestamps: spec.sct(),
        aes_hardware: true,
        close_notify: false,
    };
    settings.validate()?;
    Ok(settings)
}
