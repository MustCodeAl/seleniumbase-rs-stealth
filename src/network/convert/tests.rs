//! Unit tests of the spec-to-`rama` conversion. None of them opens a socket: the
//! proof that the settings reach the wire is `tests/impersonate_wire.rs`.

use rama::http::proto::h2::ext::HeadersDependency;
use rama::http::proto::h2::frame::{EarlyFrame, Setting, SettingId};
use rama::http::proto::h2::{PseudoHeader as RamaPseudoHeader, PseudoHeaderOrder};
use rama::net::address::ProxyProtocol;

use super::{
    ConvertError, check_emittable, http2_profile, proxy_scheme, rama_proxy_address,
    tls_client_config, validate_wire_headers,
};
use crate::identity::fingerprint::OsType;
use crate::network::proxy::route::ProxyRoute;
use crate::network::spec::akamai::Akamai;
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::h2_spec::H2Spec;
use crate::network::spec::measurement::{self, WireMeasurement};
use crate::network::spec::tls_spec::{Alps, TlsSpec};
use seleniumbase_rs::browser::config::Browser;

const CERT_COMPRESSION_ZLIB: u16 = 1;
const CERT_COMPRESSION_BROTLI: u16 = 2;
const CERT_COMPRESSION_ZSTD: u16 = 3;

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
    assert!(tls_client_config(&spec).is_ok());
    assert_eq!(measured_h2().check_reproducible(), Ok(()));
    assert!(http2_profile(&measured_h2()).is_ok());
}

#[test]
fn all_measured_entries_convert_to_rama_tls_and_h2_configs() {
    for entry in measurement::all() {
        let tls = entry.tls.without_known_gaps(&entry.provenance.known_gaps);
        assert!(
            tls_client_config(&tls).is_ok(),
            "tls_client_config failed for {}",
            entry.file_stem()
        );
        if let Some(h2) = &entry.http2 {
            let (clean_h2, _) = h2.without_unsupported_settings();
            assert!(
                http2_profile(&clean_h2).is_ok(),
                "http2_profile failed for {}",
                entry.file_stem()
            );
        }
    }
}

#[test]
fn delegated_credentials_and_a_record_size_limit_are_accepted() {
    let mut spec = effective_tls();
    spec.extensions.push(ext_id::DELEGATED_CREDENTIAL);
    spec.extensions.push(ext_id::RECORD_SIZE_LIMIT);
    spec.delegated_credentials = vec![0x0403, 0x0503];
    spec.record_size_limit = Some(16_385);
    assert_eq!(spec.check_reproducible(), Ok(()));
    assert!(tls_client_config(&spec).is_ok());
}

#[test]
fn a_tls12_only_spec_converts_cleanly() {
    let spec = tls12_only();
    assert_eq!(spec.check_reproducible(), Ok(()));
    assert!(tls_client_config(&spec).is_ok());
}

#[test]
fn unsupported_alpn_and_alps_names_are_refused() {
    let mut spec = effective_tls();
    spec.alpn = vec!["h3".to_owned()];
    assert_eq!(
        tls_client_config(&spec).err(),
        Some(ConvertError::UnsupportedAlpn("h3".to_owned()))
    );
    let mut spec = effective_tls();
    spec.alps.as_mut().expect("Chrome sends ALPS").protocols = vec!["spdy/3".to_owned()];
    assert_eq!(
        tls_client_config(&spec).err(),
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
    assert!(tls_client_config(&spec).is_ok());
}

#[test]
fn the_measured_http2_spec_becomes_the_expected_profile() {
    let spec = measured_h2();
    let profile = http2_profile(&spec).expect("converts");
    assert_eq!(
        profile.initial_connection_window_size,
        65_535 + spec.window_update
    );
    let encoded: Vec<Setting> = profile.initial_settings.encoded_entries().collect();
    assert_eq!(
        encoded,
        vec![
            Setting::new(SettingId::HeaderTableSize, spec.setting(1).expect("sent")),
            Setting::new(SettingId::EnablePush, 0),
            Setting::new(SettingId::InitialWindowSize, spec.setting(4).expect("sent")),
            Setting::new(SettingId::MaxHeaderListSize, spec.setting(6).expect("sent")),
        ]
    );
    assert_eq!(profile.initial_stream_id, 1);
    assert_eq!(
        profile.pseudo_header_order,
        PseudoHeaderOrder::from_iter([
            RamaPseudoHeader::Method,
            RamaPseudoHeader::Authority,
            RamaPseudoHeader::Scheme,
            RamaPseudoHeader::Path,
        ])
    );
    let priority = profile
        .headers_priority
        .expect("Chrome sends priority fields");
    assert_eq!(
        priority.weight, 255,
        "wire weight is 0..=255 for protocol 1..=256"
    );
    assert!(priority.exclusive);
    assert_eq!(priority.dependency, HeadersDependency::Root);
    assert!(matches!(
        profile.early_frames.first(),
        Some(EarlyFrame::Settings(_))
    ));
    assert!(matches!(
        profile.early_frames.get(1),
        Some(EarlyFrame::WindowUpdate(_))
    ));
}

#[test]
fn standalone_priority_frames_are_encoded_in_early_frames() {
    let akamai =
        Akamai::parse("1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101,7:1:0:1|m,p,a,s")
            .expect("parses");
    let spec = H2Spec::from_akamai(&akamai).expect("sendable");
    let profile = http2_profile(&spec).expect("rama encodes standalone PRIORITY frames");
    let priorities: usize = profile
        .early_frames
        .iter()
        .filter(|frame| matches!(frame, EarlyFrame::Priority(_)))
        .count();
    assert_eq!(priorities, 3);
}

#[test]
fn a_spec_with_no_window_update_keeps_the_protocol_window() {
    let mut spec = measured_h2();
    spec.window_update = 0;
    let profile = http2_profile(&spec).expect("converts");
    assert_eq!(profile.initial_connection_window_size, 65_535);
    assert!(
        !profile
            .early_frames
            .iter()
            .any(|frame| matches!(frame, EarlyFrame::WindowUpdate(_)))
    );
}

#[test]
fn out_of_range_stream_ids_and_weights_are_refused() {
    let mut spec = measured_h2();
    spec.headers_priority.as_mut().expect("sent").depends_on = 0x8000_0000;
    assert_eq!(
        http2_profile(&spec).err(),
        Some(ConvertError::StreamId(0x8000_0000))
    );
    let mut spec = measured_h2();
    spec.headers_priority.as_mut().expect("sent").weight = 0;
    assert_eq!(http2_profile(&spec).err(), Some(ConvertError::Weight(0)));
    spec.headers_priority.as_mut().expect("sent").weight = 257;
    assert_eq!(http2_profile(&spec).err(), Some(ConvertError::Weight(257)));
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[test]
fn headers_keep_their_order_and_skip_host() {
    let list = [
        pair("Host", "example.com"),
        pair("sec-ch-ua", "\"Brand\";v=\"1\""),
        pair("User-Agent", "Agent/1"),
        pair("Accept-Language", "en-US,en;q=0.9"),
    ];
    let headers = validate_wire_headers(&list).expect("converts");
    let names: Vec<&str> = headers.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["sec-ch-ua", "user-agent", "accept-language"]);
    assert_eq!(headers[1].1.as_bytes(), b"Agent/1");
}

#[test]
fn credential_values_are_marked_sensitive_and_never_printed() {
    let list = [pair("Cookie", "session=abc"), pair("Accept", "*/*")];
    let headers = validate_wire_headers(&list).expect("converts");
    assert!(headers[0].1.is_sensitive());
    assert!(!headers[1].1.is_sensitive());
    assert!(!format!("{headers:?}").contains("session=abc"));
}

#[test]
fn a_header_that_cannot_be_sent_is_refused_without_its_value() {
    let bad_name = [pair("Bad Name", "x")];
    assert!(matches!(
        validate_wire_headers(&bad_name),
        Err(ConvertError::Header {
            reason: "not a valid name",
            ..
        })
    ));
    let bad_value = [pair("X-Test", "line\nbreak secret")];
    let error = validate_wire_headers(&bad_value).expect_err("refused");
    assert!(matches!(
        &error,
        ConvertError::Header {
            reason: "not a valid value",
            ..
        }
    ));
    assert!(!error.to_string().contains("secret"));
}

#[test]
fn socks5_proxy_scheme_normalizes_to_remote_dns() {
    assert_eq!(proxy_scheme("socks5"), "socks5h");
    assert_eq!(proxy_scheme("socks5h"), "socks5h");
    assert_eq!(proxy_scheme("http"), "http");
    for spec in [
        "socks5://alice:s3cret@10.0.0.1:1080",
        "socks5h://10.0.0.1:1080",
    ] {
        let route = ProxyRoute::parse(spec, None).expect("parses");
        let addr = rama_proxy_address(&route).expect("converts");
        assert!(
            matches!(
                addr.protocol,
                ProxyProtocol::Socks5 {
                    remote_dns: true,
                    ..
                }
            ),
            "{spec}: expected remote DNS SOCKS5, got {:?}",
            addr.protocol
        );
    }
}
