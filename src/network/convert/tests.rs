//! Unit tests of the spec-to-`phantom-profile` conversion. None of them opens a socket: the
//! proof that the settings reach the wire is `tests/impersonate_wire.rs`.

use phantom::profile::{
    CertificateCompression, ClientHelloExtension, ClientHelloExtensionOrder, EchSettings,
    Http2Priority, Http2PseudoHeader, Http2Setting, NamedGroup, SignatureScheme, TlsVersion,
};

use super::{
    CERT_COMPRESSION_BROTLI, CERT_COMPRESSION_ZLIB, CERT_COMPRESSION_ZSTD, ConvertError,
    HeaderCasing, check_emittable, cookie_placement_from_headers, http2_settings, phantom_headers,
    request_template, tls_settings,
};
use crate::identity::fingerprint::OsType;
use crate::network::spec::akamai::Akamai;
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::h2_spec::H2Spec;
use crate::network::spec::measurement::{self, WireMeasurement};
use crate::network::spec::tls_spec::{Alps, TlsSpec};
use seleniumbase_rs::browser::config::Browser;

fn chrome() -> &'static WireMeasurement {
    measurement::get(Browser::Chrome, OsType::Macos).expect("Chrome on macOS is measured")
}

/// The measured TLS spec with the parts `BoringSSL` cannot send taken out.
fn effective_tls() -> TlsSpec {
    let chrome = chrome();
    chrome.tls.without_known_gaps(&chrome.provenance.known_gaps)
}

fn measured_h2() -> H2Spec {
    chrome().http2.clone().expect("the HTTP/2 capture exists")
}

/// A TLS 1.2-only spec derived from the measured one: the extensions that need TLS 1.3 are gone.
fn tls12_only() -> TlsSpec {
    let mut spec = effective_tls();
    let tls13 = [
        ext_id::SUPPORTED_VERSIONS,
        ext_id::PSK_KEY_EXCHANGE_MODES,
        ext_id::KEY_SHARE,
        ext_id::ALPS,
        ext_id::ENCRYPTED_CLIENT_HELLO,
    ];
    spec.extensions.retain(|id| !tls13.contains(id));
    spec.supported_versions.clear();
    spec.psk_modes.clear();
    spec.key_share_groups.clear();
    spec.alps = None;
    spec.cipher_suites
        .retain(|id| !(0x1301..=0x1303).contains(id));
    spec.supported_groups.retain(|id| *id != 0x11EC);
    spec
}

#[test]
fn the_measured_spec_passes_every_check() {
    let spec = effective_tls();
    assert_eq!(spec.check_reproducible(), Ok(()));
    assert_eq!(check_emittable(&spec), Ok(()));
    assert_eq!(measured_h2().check_reproducible(), Ok(()));
}

#[test]
fn the_cipher_list_names_every_suite_in_order_and_round_trips() {
    let spec = effective_tls();
    let settings = tls_settings(&spec).expect("converts");
    let ids: Vec<u16> = settings
        .cipher_suites
        .iter()
        .map(|suite| suite.iana_id())
        .collect();
    assert_eq!(ids, spec.cipher_suites);
}

#[test]
fn the_signature_algorithms_and_groups_round_trip() {
    let spec = effective_tls();
    let settings = tls_settings(&spec).expect("converts");
    assert_eq!(
        settings.signature_schemes.len(),
        spec.signature_algorithms.len()
    );
    assert_eq!(
        settings.groups,
        vec![
            NamedGroup::X25519MlKem768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
        ]
    );
}

#[test]
fn every_switch_follows_the_spec() {
    let spec = effective_tls();
    let settings = tls_settings(&spec).expect("converts");
    assert_eq!(settings.grease, spec.grease);
    assert_eq!(
        settings.extension_order,
        ClientHelloExtensionOrder::Permuted
    );
    assert!(settings.request_ocsp_staple && spec.ocsp_stapling());
    assert!(settings.request_signed_certificate_timestamps && spec.sct());
    assert!(matches!(settings.ech, EchSettings::Grease(_)) && spec.ech_grease());
    assert!(settings.session_tickets.is_enabled() && spec.session_ticket());
    assert_eq!(settings.record_size_limit, spec.record_size_limit);
    assert_eq!(
        settings.alpn_protocols,
        vec![Box::from(&b"h2"[..]), Box::from(&b"http/1.1"[..])]
    );
    let alps = settings.alps.as_ref().expect("Chrome sends ALPS");
    assert_eq!(alps.protocol.as_ref(), b"h2");
    assert!(alps.use_new_codepoint);
    assert_eq!(settings.versions.min(), TlsVersion::Tls12);
    assert_eq!(settings.versions.max(), TlsVersion::Tls13);
    assert_eq!(
        settings.key_shares,
        vec![NamedGroup::X25519MlKem768, NamedGroup::X25519]
    );
    assert_eq!(
        settings.certificate_compression,
        vec![CertificateCompression::Brotli]
    );
    assert_eq!(settings.delegated_credential_schemes, []);
}

#[test]
fn delegated_credentials_and_a_record_size_limit_are_passed_on() {
    let mut spec = effective_tls();
    spec.extensions.push(ext_id::DELEGATED_CREDENTIAL);
    spec.extensions.push(ext_id::RECORD_SIZE_LIMIT);
    spec.delegated_credentials = vec![0x0403, 0x0503];
    spec.record_size_limit = Some(16_385);
    assert_eq!(spec.check_reproducible(), Ok(()));
    let settings = tls_settings(&spec).expect("converts");
    assert_eq!(
        settings.delegated_credential_schemes,
        vec![
            SignatureScheme::EcdsaSecp256r1Sha256,
            SignatureScheme::EcdsaSecp384r1Sha384,
        ]
    );
    assert_eq!(settings.record_size_limit, Some(16_385));
}

#[test]
fn a_permuting_spec_leaves_the_order_to_boringssl() {
    let settings = tls_settings(&effective_tls()).expect("converts");
    assert_eq!(
        settings.extension_order,
        ClientHelloExtensionOrder::Permuted
    );
}

#[test]
fn a_spec_that_does_not_permute_pins_its_extension_order_after_the_unlisted_handlers() {
    let mut spec = effective_tls();
    spec.permute_extensions = false;
    let settings = tls_settings(&spec).expect("converts");
    let ClientHelloExtensionOrder::Fixed(pinned) = settings.extension_order else {
        panic!("expected fixed extension order");
    };
    let wanted: Vec<ClientHelloExtension> = spec
        .extensions
        .iter()
        .filter_map(|&id| super::client_hello_extension(id))
        .collect();
    assert!(
        pinned.len() > wanted.len(),
        "the unlisted handlers come first"
    );
    assert!(
        pinned.ends_with(&wanted),
        "the spec's own order comes last, unchanged"
    );
}

/// A spec that does not permute, with its extensions ending in `last`.
fn pinned_ending_in(last: u16) -> TlsSpec {
    let mut spec = effective_tls();
    spec.permute_extensions = false;
    spec.extensions.retain(|id| *id != last);
    spec.extensions.push(last);
    spec
}

#[test]
fn padding_cannot_be_requested_explicitly_on_pinned_hello() {
    let mut spec = pinned_ending_in(ext_id::EXTENDED_MASTER_SECRET);
    spec.grease = false;
    assert_eq!(
        check_emittable(&spec),
        Ok(()),
        "an empty last extension no longer forces padding in phantom-btls"
    );
    spec.extensions.push(ext_id::PADDING);
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::PaddingUnavailable),
        "padding cannot be requested directly on a non-permuting hello"
    );
    spec.grease = true;
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::PaddingUnavailable),
        "GREASE also cannot request padding directly"
    );
}

#[test]
fn padding_cannot_be_asked_for_after_a_non_empty_extension() {
    let mut spec = pinned_ending_in(ext_id::ALPN);
    spec.grease = false;
    assert_eq!(check_emittable(&spec), Ok(()));
    spec.extensions.push(ext_id::PADDING);
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::PaddingUnavailable)
    );
}

#[test]
fn a_permuting_spec_is_not_judged_for_padding() {
    let mut spec = effective_tls();
    spec.grease = false;
    spec.extensions.push(ext_id::PADDING);
    assert!(spec.permute_extensions);
    assert_eq!(check_emittable(&spec), Ok(()));
}

#[test]
fn a_tls12_only_spec_caps_the_version_and_sends_no_tls13_key_shares() {
    let spec = tls12_only();
    assert_eq!(spec.check_reproducible(), Ok(()));
    let settings = tls_settings(&spec).expect("converts");
    assert_eq!(settings.versions.max(), TlsVersion::Tls12);
    assert_eq!(settings.versions.min(), TlsVersion::Tls12);
    assert_eq!(settings.key_shares, []);
    assert!(settings.alps.is_none());
    assert_eq!(settings.certificate_compression, []);
}

#[test]
fn unsupported_alpn_and_alps_names_are_refused() {
    let mut spec = effective_tls();
    spec.alpn = vec!["h3".to_owned()];
    assert_eq!(
        tls_settings(&spec).err(),
        Some(ConvertError::UnsupportedAlpn("h3".to_owned()))
    );
    let mut spec = effective_tls();
    spec.alps.as_mut().expect("Chrome sends ALPS").protocols = vec!["spdy/3".to_owned()];
    assert_eq!(
        tls_settings(&spec).err(),
        Some(ConvertError::UnsupportedAlps("spdy/3".to_owned()))
    );
}

#[test]
fn the_tls13_suites_must_come_before_every_other_suite() {
    let mut spec = effective_tls();
    spec.cipher_suites.rotate_left(3);
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::Tls13SuitesNotFirst)
    );
    let mut spec = effective_tls();
    spec.cipher_suites[..3].reverse();
    assert_eq!(
        check_emittable(&spec),
        Ok(()),
        "any order among the TLS 1.3 suites"
    );
}

#[test]
fn versions_with_a_hole_are_refused() {
    let mut spec = effective_tls();
    spec.supported_versions = vec![0x0304, 0x0302];
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::VersionGap(vec![0x0304, 0x0302]))
    );
}

#[test]
fn an_extension_boringssl_always_sends_cannot_be_left_out() {
    for id in [0x000A, 0x000D] {
        let mut spec = effective_tls();
        spec.extensions.retain(|known| *known != id);
        assert_eq!(
            check_emittable(&spec),
            Err(ConvertError::ExtensionAlwaysSent(id))
        );
    }
}

#[test]
fn the_legacy_extensions_follow_the_lowest_version() {
    for id in [0x000B, 0x0017, 0xFF01] {
        let mut spec = effective_tls();
        spec.extensions.retain(|known| *known != id);
        assert_eq!(
            check_emittable(&spec),
            Err(ConvertError::ExtensionAlwaysSent(id)),
            "a TLS 1.2 hello always carries {id:#06x}"
        );
    }
    let mut spec = effective_tls();
    spec.supported_versions = vec![0x0304];
    assert!(matches!(
        check_emittable(&spec),
        Err(ConvertError::ExtensionVersion { id: 0x000B, .. })
    ));
}

#[test]
fn the_session_ticket_extension_is_tls12_only() {
    let mut spec = effective_tls();
    spec.supported_versions = vec![0x0304];
    spec.extensions
        .retain(|id| ![0x000B, 0x0017, 0xFF01].contains(id));
    assert!(spec.session_ticket());
    assert!(matches!(
        check_emittable(&spec),
        Err(ConvertError::ExtensionVersion { id: 0x0023, .. })
    ));
}

#[test]
fn alps_needs_tls13_and_an_alpn_list() {
    let mut spec = tls12_only();
    spec.alps = Some(Alps {
        protocols: vec!["h2".to_owned()],
        new_codepoint: true,
    });
    assert!(matches!(
        check_emittable(&spec),
        Err(ConvertError::ExtensionVersion { id: 0x44CD, .. })
    ));
    let mut spec = effective_tls();
    spec.alpn.clear();
    assert!(matches!(
        check_emittable(&spec),
        Err(ConvertError::ExtensionVersion { id: 0x44CD, .. })
    ));
}

#[test]
fn ids_with_no_phantom_name_are_refused_when_settings_are_built() {
    let mut spec = effective_tls();
    spec.cipher_suites.push(0xBEEF);
    assert_eq!(
        tls_settings(&spec).err(),
        Some(ConvertError::CipherName(0xBEEF))
    );
    let mut spec = effective_tls();
    spec.signature_algorithms.push(0xBEEF);
    assert_eq!(
        tls_settings(&spec).err(),
        Some(ConvertError::SigalgName(0xBEEF))
    );
    let mut spec = effective_tls();
    spec.supported_groups.push(0xBEEF);
    assert_eq!(
        tls_settings(&spec).err(),
        Some(ConvertError::GroupName(0xBEEF))
    );
}

#[test]
fn the_tls13_extensions_follow_the_highest_version() {
    for id in [0x002B, 0x002D, 0x0033] {
        let mut spec = effective_tls();
        spec.extensions.retain(|known| *known != id);
        assert_eq!(
            check_emittable(&spec),
            Err(ConvertError::ExtensionAlwaysSent(id))
        );
    }
    let mut spec = tls12_only();
    spec.extensions.push(ext_id::PSK_KEY_EXCHANGE_MODES);
    assert!(matches!(
        check_emittable(&spec),
        Err(ConvertError::ExtensionVersion { id: 0x002D, .. })
    ));
}

#[test]
fn a_post_quantum_group_needs_tls13() {
    let mut spec = tls12_only();
    spec.supported_groups.insert(0, 0x11EC);
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::GroupNeedsTls13(0x11EC))
    );
}

#[test]
fn zlib_brotli_and_zstd_certificates_are_mapped() {
    let mut spec = effective_tls();
    spec.cert_compression = vec![4];
    assert_eq!(
        check_emittable(&spec),
        Err(ConvertError::CertCompression(4))
    );
    spec.cert_compression = vec![
        CERT_COMPRESSION_ZLIB,
        CERT_COMPRESSION_BROTLI,
        CERT_COMPRESSION_ZSTD,
    ];
    assert_eq!(check_emittable(&spec), Ok(()));
    let settings = tls_settings(&spec).expect("converts");
    assert_eq!(
        settings.certificate_compression,
        vec![
            CertificateCompression::Zlib,
            CertificateCompression::Brotli,
            CertificateCompression::Zstd,
        ]
    );
}

#[test]
fn the_measured_http2_spec_becomes_the_expected_settings() {
    let spec = measured_h2();
    let settings = http2_settings(&spec).expect("converts");
    assert_eq!(
        settings.initial_connection_window_size,
        65_535 + spec.window_update
    );
    assert_eq!(
        settings.initial_settings,
        vec![
            Http2Setting::HeaderTableSize(spec.setting(1).expect("sent")),
            Http2Setting::EnablePush(false),
            Http2Setting::InitialWindowSize(spec.setting(4).expect("sent")),
            Http2Setting::MaxHeaderListSize(spec.setting(6).expect("sent")),
        ]
    );
    assert_eq!(settings.streams.first_stream_id, 1);
    assert_eq!(
        settings.pseudo_header_order,
        vec![
            Http2PseudoHeader::Method,
            Http2PseudoHeader::Authority,
            Http2PseudoHeader::Scheme,
            Http2PseudoHeader::Path,
        ]
    );
    let priority = spec.headers_priority.expect("Chrome sends priority fields");
    assert_eq!(priority.weight, 256, "protocol weights run from 1 to 256");
    assert_eq!(
        settings.headers_priority,
        Some(Http2Priority {
            dependency_stream_id: 0,
            weight: 256,
            exclusive: true,
        })
    );
}

#[test]
fn standalone_priority_frames_are_refused_honestly() {
    let akamai =
        Akamai::parse("1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:1:0:1|m,p,a,s")
            .expect("parses");
    let spec = H2Spec::from_akamai(&akamai).expect("sendable");
    assert_eq!(
        http2_settings(&spec).err(),
        Some(ConvertError::UnsupportedPriorityFrames)
    );
}

#[test]
fn a_spec_with_no_window_update_keeps_the_protocol_window() {
    let mut spec = measured_h2();
    spec.window_update = 0;
    let settings = http2_settings(&spec).expect("converts");
    assert_eq!(settings.initial_connection_window_size, 65_535);
}

#[test]
fn out_of_range_stream_ids_and_weights_are_refused() {
    let mut spec = measured_h2();
    spec.headers_priority.as_mut().expect("sent").depends_on = 0x8000_0000;
    assert_eq!(
        http2_settings(&spec).err(),
        Some(ConvertError::StreamId(0x8000_0000))
    );
    let mut spec = measured_h2();
    spec.headers_priority.as_mut().expect("sent").weight = 0;
    assert_eq!(http2_settings(&spec).err(), Some(ConvertError::Weight(0)));
    spec.headers_priority.as_mut().expect("sent").weight = 257;
    assert_eq!(http2_settings(&spec).err(), Some(ConvertError::Weight(257)));
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[test]
fn headers_keep_their_order_and_spelling_and_skip_host() {
    let list = [
        pair("Host", "example.com"),
        pair("sec-ch-ua", "\"Brand\";v=\"1\""),
        pair("User-Agent", "Agent/1"),
        pair("Accept-Language", "en-US,en;q=0.9"),
    ];
    let http1 = phantom_headers(&list, HeaderCasing::Preserve).expect("converts");
    let names: Vec<&str> = http1.iter().map(phantom::RequestHeader::name).collect();
    assert_eq!(names, ["sec-ch-ua", "User-Agent", "Accept-Language"]);
    assert_eq!(http1[1].value(), b"Agent/1");

    let http2 = phantom_headers(&list, HeaderCasing::Lowercase).expect("converts");
    let h2_names: Vec<&str> = http2.iter().map(phantom::RequestHeader::name).collect();
    assert_eq!(h2_names, ["sec-ch-ua", "user-agent", "accept-language"]);
}

#[test]
fn request_template_validates_and_places_cookies_after_accept_language() {
    let h1 = [
        pair("User-Agent", "Agent/1"),
        pair("Accept", "*/*"),
        pair("Accept-Language", "en-US"),
    ];
    let h2 = [
        pair("User-Agent", "Agent/1"),
        pair("Accept", "*/*"),
        pair("Accept-Language", "en-US"),
        pair("priority", "u=0, i"),
    ];
    let template = request_template(&h1, &h2).expect("valid template");
    assert_eq!(template.http1_fields.len(), 3);
    assert_eq!(template.http2_fields.len(), 4);
    assert!(template.http3_fields.is_some());

    let placement = cookie_placement_from_headers(&h1);
    assert_eq!(
        placement.insertion_index(["user-agent", "accept", "accept-language", "priority"]),
        Some(3)
    );
}

#[test]
fn only_groups_with_a_key_share_implementation_get_a_key_share() {
    let mut spec = effective_tls();
    spec.supported_groups.push(0x0100);
    spec.key_share_groups = vec![0x0100];
    assert_eq!(
        check_emittable(&spec),
        Ok(()),
        "ffdhe2048 key share is supported by phantom-btls"
    );
    spec.key_share_groups = vec![0x0102];
    assert_eq!(check_emittable(&spec), Err(ConvertError::KeyShare(0x0102)));
    spec.key_share_groups = vec![0x001D];
    assert_eq!(
        check_emittable(&spec),
        Ok(()),
        "offered, with supported key share"
    );
}

#[test]
fn credential_values_are_marked_sensitive_and_never_printed() {
    let list = [pair("Cookie", "session=abc"), pair("Accept", "*/*")];
    let headers = phantom_headers(&list, HeaderCasing::Preserve).expect("converts");
    assert!(headers[0].is_sensitive());
    assert!(!headers[1].is_sensitive());
    assert!(!format!("{headers:?}").contains("session=abc"));
}

#[test]
fn a_header_that_cannot_be_sent_is_refused_without_its_value() {
    let bad_name = [pair("Bad Name", "x")];
    assert!(matches!(
        phantom_headers(&bad_name, HeaderCasing::Preserve),
        Err(ConvertError::Header {
            reason: "not a valid name",
            ..
        })
    ));
    let bad_value = [pair("X-Test", "line\nbreak secret")];
    let error = phantom_headers(&bad_value, HeaderCasing::Preserve).expect_err("refused");
    assert!(matches!(
        &error,
        ConvertError::Header {
            reason: "not a valid value",
            ..
        }
    ));
    assert!(!error.to_string().contains("secret"));
}
