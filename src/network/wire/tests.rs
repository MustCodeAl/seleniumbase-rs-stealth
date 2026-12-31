//! Unit tests of the impersonation profile and its custom builder. None of them opens a socket:
//! the proof that a profile reaches the wire is `tests/impersonate_wire.rs`.

use super::{WireFormat, WireFormatError, WireProtocol};
use crate::identity::fingerprint::{Fingerprint, OsType, Spoof};
use crate::network::convert::ConvertError;
use crate::network::proxy::geo::{Locale, LocaleExt};
use crate::network::spec::client_hello::ext_id;
use crate::network::spec::h2_spec::H2SpecError;
use crate::network::spec::header_spec::{ClientHeaders, HeaderSource, RequestShape};
use crate::network::spec::measurement::{self, KnownGap, WireMeasurement, WireMeasurementError};
use crate::network::spec::tls_spec::TlsSpecError;
use seleniumbase_rs::browser::config::Browser;

/// The measured Chrome file, including the evidence the headers were derived from.
const CHROME_FILE: &str = include_str!("../spec/measured/chrome-155-macos.json");

fn chrome() -> WireFormat {
    WireFormat::for_system(Browser::Chrome, OsType::Macos).expect("Chrome on macOS is measured")
}

/// The headers the browser sent in one probe of the HTTP/2 pass, pseudo-headers left out.
fn evidence(probe: &str) -> Vec<(String, String)> {
    let file: serde_json::Value = serde_json::from_str(CHROME_FILE).expect("valid JSON");
    let probes = file["capture"]["h2"]["probes"].as_array().expect("probes");
    let entry = probes
        .iter()
        .find(|entry| entry["probe"] == probe)
        .expect("the probe was captured");
    entry["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .map(|pair| {
            (
                pair[0].as_str().expect("name").to_owned(),
                pair[1].as_str().expect("value").to_owned(),
            )
        })
        .filter(|(name, _)| !name.starts_with(':'))
        .collect()
}

fn lowercase(list: Vec<(String, String)>) -> Vec<(String, String)> {
    list.into_iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .collect()
}

#[test]
fn the_measured_profile_keeps_its_gaps_and_sends_a_reproducible_spec() {
    let profile = chrome();
    assert_eq!(profile.source(), "chrome-155-macos");
    assert_eq!(profile.major(), 155);
    assert_eq!(
        profile.known_gaps(),
        [
            KnownGap::TrustAnchorsExtension,
            KnownGap::MlDsaSignatureAlgorithms
        ]
    );
    assert!(!profile.tls_spec().has_extension(ext_id::TRUST_ANCHORS));
    assert_eq!(profile.validate(), Ok(()));
    assert_eq!(profile.dropped_settings(), []);
    let measured = measurement::get(Browser::Chrome, OsType::Macos).expect("measured");
    assert_eq!(profile.client_headers().user_agent, measured.user_agent);
    assert_eq!(profile.tls_spec().grease, measured.tls.grease);
    assert_eq!(
        profile.h2_spec(),
        measured.http2.as_ref().expect("measured")
    );
}

#[test]
fn an_entry_without_its_http2_spec_or_hints_is_not_a_profile() {
    let mut entry = WireMeasurement::from_json("chrome", CHROME_FILE).expect("the measured file");
    let hints = entry.client_hints.take();
    assert!(hints.is_some());
    assert_eq!(
        WireFormat::from_measured(&entry),
        Err(WireFormatError::Incomplete {
            what: "client hints"
        })
    );
    entry.client_hints = hints;
    entry.http2 = None;
    assert_eq!(
        WireFormat::from_measured(&entry),
        Err(WireFormatError::Incomplete {
            what: "HTTP/2 spec"
        })
    );
}

#[test]
fn a_measured_profile_names_its_browser_and_system() {
    let profile = chrome();
    assert_eq!(profile.kind(), Browser::Chrome);
    assert_eq!(profile.os(), OsType::Macos);
    assert!(profile.header_spec().document.len() > 5);
    assert!(profile.client_headers().sec_ch_ua.is_some());
}

#[test]
fn a_fingerprint_without_a_user_agent_or_a_chrome_version_is_refused() {
    let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 3, 155);
    let without = fingerprint
        .to_builder()
        .user_agent(Spoof::Natural)
        .build()
        .expect("builds");
    assert!(matches!(
        WireFormat::from_fingerprint(&without),
        Err(WireFormatError::Fingerprint(_))
    ));
    let unknown = fingerprint
        .to_builder()
        .user_agent("CustomClient/1.0")
        .build()
        .expect("builds");
    assert!(matches!(
        WireFormat::from_fingerprint(&unknown),
        Err(WireFormatError::Fingerprint(_))
    ));
}

#[test]
fn newest_measured_chrome_is_the_default() {
    let newest = WireFormat::measured(Browser::Chrome).expect("measured");
    assert_eq!(newest, chrome());
}

#[test]
fn an_unmeasured_system_is_refused_not_guessed() {
    for (kind, os) in [
        (Browser::Chrome, OsType::Ios),
        (Browser::Safari, OsType::Windows),
        (Browser::Safari, OsType::Linux),
        (Browser::Safari, OsType::Android),
    ] {
        let error = WireFormat::for_system(kind, os).expect_err("not measured");
        assert_eq!(
            error,
            WireFormatError::Measurement(WireMeasurementError::NotMeasured { kind, os })
        );
    }
}

#[test]
fn the_document_headers_equal_what_chrome_sent() {
    let rendered = chrome()
        .headers_for(RequestShape::Document, None, WireProtocol::Http2)
        .expect("renders");
    assert_eq!(lowercase(rendered), evidence("document"));
}

#[test]
fn the_fetch_headers_equal_what_chrome_sent_for_the_headers_the_spec_names() {
    let profile = chrome();
    let rendered = profile
        .headers_for(RequestShape::Fetch, None, WireProtocol::Http2)
        .expect("renders");
    let spec_names: Vec<String> = profile
        .header_spec()
        .fetch
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .chain(["priority".to_owned()])
        .collect();
    let sent: Vec<(String, String)> = evidence("fetch")
        .into_iter()
        .filter(|(name, _)| spec_names.contains(name))
        .collect();
    assert_eq!(lowercase(rendered), sent);
}

#[test]
fn http1_requests_carry_no_priority_header() {
    let profile = chrome();
    let h1 = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http1)
        .expect("renders");
    let h2 = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http2)
        .expect("renders");
    assert!(h1.iter().all(|(name, _)| name != "priority"));
    assert_eq!(h2.len(), h1.len() + 1);
    assert_eq!(h2.last().map(|(name, _)| name.as_str()), Some("priority"));
    assert_eq!(h1.as_slice(), h2.get(..h1.len()).expect("a prefix"));
}

#[test]
fn a_cookie_is_added_per_request_in_its_place_and_never_kept() {
    let mut profile = chrome();
    profile.headers = profile
        .headers
        .with_header(RequestShape::Document, "Cookie", HeaderSource::Cookie)
        .expect("valid");
    let with = profile
        .headers_for(RequestShape::Document, Some("sid=1"), WireProtocol::Http1)
        .expect("renders");
    assert!(
        with.iter()
            .any(|(name, value)| name == "Cookie" && value == "sid=1")
    );
    let without = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http1)
        .expect("renders");
    assert!(without.iter().all(|(name, _)| name != "Cookie"));
    assert!(profile.client_headers().cookie.is_none());
    assert!(!format!("{:?}", profile.client_headers()).contains("sid=1"));
}

#[test]
fn a_cookie_without_a_slot_goes_after_accept_language() {
    let profile = chrome();
    assert!(
        profile
            .header_spec()
            .document
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("cookie"))
    );
    let list = profile
        .headers_for(RequestShape::Document, Some("sid=1"), WireProtocol::Http2)
        .expect("renders");
    let names: Vec<&str> = list.iter().map(|(name, _)| name.as_str()).collect();
    let language = names
        .iter()
        .position(|name| name.eq_ignore_ascii_case("accept-language"))
        .expect("Chrome sends a language");
    assert_eq!(names.get(language + 1), Some(&"Cookie"));
    assert_eq!(names.last(), Some(&"priority"), "priority stays last");
    let without = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http2)
        .expect("renders");
    assert_eq!(without.len() + 1, list.len());
}

#[test]
fn a_random_profile_rides_the_measured_chrome_and_claims_its_version() {
    let profile = WireFormat::random(7).expect("builds");
    assert_eq!(profile.kind(), Browser::Chrome);
    assert!(
        profile
            .client_headers()
            .user_agent
            .contains(&format!("Chrome/{}.", profile.major()))
    );
    let expected_tls = WireFormat::for_system(Browser::Chrome, profile.os())
        .expect("measured")
        .tls_spec()
        .clone();
    assert_eq!(profile.tls_spec(), &expected_tls);
    assert_eq!(profile, WireFormat::random(7).expect("builds"));
}

#[test]
fn a_fingerprint_for_any_supported_browser_and_chromium_major_builds_a_wire_format() {
    for (name, fp, expected_kind) in vec![
        (
            "chrome_win",
            Fingerprint::windows_desktop(),
            Browser::Chrome,
        ),
        ("chrome_mac", Fingerprint::macos_desktop(), Browser::Chrome),
        (
            "chrome_linux",
            Fingerprint::linux_desktop(),
            Browser::Chrome,
        ),
        (
            "chrome_android",
            Fingerprint::android_mobile(),
            Browser::Chrome,
        ),
        ("edge", Fingerprint::edge_desktop(), Browser::Edge),
        ("brave", Fingerprint::brave_desktop(), Browser::Brave),
        ("opera", Fingerprint::opera_desktop(), Browser::Opera),
        ("vivaldi", Fingerprint::vivaldi_desktop(), Browser::Chrome),
        (
            "firefox_win",
            Fingerprint::firefox_desktop(),
            Browser::Firefox,
        ),
        (
            "firefox_android",
            Fingerprint::firefox_android(),
            Browser::Firefox,
        ),
        ("safari_mac", Fingerprint::safari_macos(), Browser::Safari),
        (
            "safari_ios",
            Fingerprint::ios_mobile_safari(),
            Browser::Safari,
        ),
    ] {
        let profile =
            WireFormat::from_fingerprint(&fp).unwrap_or_else(|err| panic!("{name} failed: {err}"));
        assert_eq!(profile.kind(), expected_kind, "{name}");
        assert_eq!(
            Some(profile.client_headers().user_agent.as_str()),
            fp.user_agent().as_str(),
            "{name}"
        );
        if expected_kind.is_chromium_based() {
            assert!(
                profile.client_headers().sec_ch_ua.is_some(),
                "{name} must emit sec-ch-ua"
            );
        } else {
            assert!(
                profile.client_headers().sec_ch_ua.is_none(),
                "{name} must not emit sec-ch-ua"
            );
        }
    }
}

#[test]
fn an_unmeasured_browser_os_pair_is_refused() {
    let chrome_ios = Fingerprint::randomized_with_major(OsType::Macos, 3, 155)
        .to_builder()
        .os_type(OsType::Ios)
        .build()
        .expect("builds");
    assert!(matches!(
        WireFormat::from_fingerprint(&chrome_ios),
        Err(WireFormatError::Measurement(
            WireMeasurementError::NotMeasured { .. }
        ))
    ));
    let safari_win = Fingerprint::safari_macos()
        .to_builder()
        .os_type(OsType::Windows)
        .build()
        .expect("builds");
    assert!(matches!(
        WireFormat::from_fingerprint(&safari_win),
        Err(WireFormatError::Measurement(
            WireMeasurementError::NotMeasured { .. }
        ))
    ));
    let firefox_with_chrome_ua = Fingerprint::randomized_with_major(OsType::Macos, 3, 155)
        .to_builder()
        .browser_type(crate::identity::fingerprint::BrowserType::Firefox)
        .browser_brand(crate::identity::fingerprint::BrowserBrand::Firefox)
        .build()
        .expect("builds");
    assert!(matches!(
        WireFormat::from_fingerprint(&firefox_with_chrome_ua),
        Err(WireFormatError::Fingerprint(_))
    ));
}

#[test]
fn a_fingerprint_gives_its_identity_to_the_headers() {
    let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 11, 155);
    let profile = WireFormat::from_fingerprint(&fingerprint).expect("builds");
    let identity = profile.client_headers();
    assert_eq!(
        Some(identity.user_agent.as_str()),
        fingerprint.user_agent().as_str()
    );
    assert_eq!(
        identity.accept_language.as_deref(),
        fingerprint.accept_languages().as_str()
    );
    let hints = fingerprint.client_hints().value().expect("Chrome hints");
    assert_eq!(
        identity.sec_ch_ua,
        ClientHeaders::new("").client_hints_from(hints).sec_ch_ua
    );
}

#[test]
fn a_fingerprint_without_its_own_hints_sends_computed_ones_and_a_measured_profile_captured_ones() {
    let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 11, 155)
        .to_builder()
        .client_hints(Spoof::Natural)
        .build()
        .expect("builds");
    let profile = WireFormat::from_fingerprint(&fingerprint).expect("builds");
    let computed = ClientHeaders::from_fingerprint(&fingerprint).expect("a user agent");
    assert_eq!(profile.client_headers().sec_ch_ua, computed.sec_ch_ua);
    assert!(
        computed
            .sec_ch_ua
            .as_deref()
            .is_some_and(|value| value.contains("\"Google Chrome\";v=\"155\"")),
        "{computed:?}"
    );

    let captured = measurement::get(Browser::Chrome, OsType::Macos)
        .expect("an entry")
        .client_hints
        .clone()
        .expect("captured hints");
    assert_eq!(
        chrome().client_headers().sec_ch_ua,
        ClientHeaders::new("")
            .client_hints_from(&captured)
            .sec_ch_ua
    );
}

#[test]
fn a_fingerprints_locale_sets_the_accept_language() {
    let german = Locale::by_tag("de-DE").expect("a known locale");
    let fingerprint = german
        .localize(&Fingerprint::randomized_with_major(OsType::Macos, 11, 155))
        .expect("localizes");
    let profile = WireFormat::from_fingerprint(&fingerprint).expect("builds");
    assert_eq!(
        profile.client_headers().accept_language,
        Some(german.accept_language())
    );
}

fn base_ja3() -> String {
    chrome().tls_spec().ja3().to_string()
}

#[test]
fn a_custom_ja3_is_accepted_and_pins_the_extension_order() {
    let ja3 = base_ja3();
    let profile = WireFormat::builder()
        .ja3(&ja3)
        .expect("accepted")
        .build()
        .expect("builds");
    assert!(!profile.tls_spec().permute_extensions);
    assert_eq!(profile.tls_spec().ja3().to_string(), ja3);
}

#[test]
fn a_ja3_with_an_extension_the_stack_cannot_send_is_refused_by_name() {
    let with_trust_anchors = base_ja3().replace("-43-", "-51764-43-");
    let error = WireFormat::builder()
        .ja3(&with_trust_anchors)
        .expect_err("0xCA34 cannot be emitted");
    assert!(matches!(
        error,
        WireFormatError::Tls(TlsSpecError::UnsupportedExtension { id: 0xCA34, .. })
    ));
}

#[test]
fn a_malformed_fingerprint_is_refused_by_name() {
    assert!(matches!(
        WireFormat::builder().ja3("771,4865"),
        Err(WireFormatError::Ja3(_))
    ));
    assert!(matches!(
        WireFormat::builder().ja4_r("t13"),
        Err(WireFormatError::Ja4(_))
    ));
    assert!(matches!(
        WireFormat::builder().peetprint("1|2"),
        Err(WireFormatError::Peetprint(_))
    ));
    assert!(matches!(
        WireFormat::builder().akamai("1:2"),
        Err(WireFormatError::Akamai(_))
    ));
}

#[test]
fn a_ja3_without_what_boringssl_always_sends_is_refused_by_name() {
    let without_groups_extension = base_ja3().replacen("-10-", "-", 1);
    let error = WireFormat::builder()
        .ja3(&without_groups_extension)
        .expect_err("supported_groups is always sent");
    assert!(
        matches!(
            error,
            WireFormatError::Convert(ConvertError::ExtensionAlwaysSent(0x000A))
                | WireFormatError::Tls(_)
        ),
        "{error:?}"
    );
}

#[test]
fn a_custom_ja4_r_and_ja4_ro_round_trip_through_the_base() {
    let base = chrome();
    let sorted = base
        .tls_spec()
        .ja4_raw(crate::network::spec::ja4::Ja4Order::Sorted)
        .to_string();
    let original = base
        .tls_spec()
        .ja4_raw(crate::network::spec::ja4::Ja4Order::Original)
        .to_string();
    let from_sorted = WireFormat::builder()
        .ja4_r(&sorted)
        .expect("accepted")
        .build()
        .expect("builds");
    assert_eq!(from_sorted.tls_spec().ja4(), base.tls_spec().ja4());
    let from_original = WireFormat::builder()
        .ja4_ro(&original)
        .expect("accepted")
        .build()
        .expect("builds");
    assert!(!from_original.tls_spec().permute_extensions);
    assert_eq!(
        from_original.tls_spec().extensions,
        base.tls_spec().extensions
    );
}

#[test]
fn custom_signature_algorithms_are_checked() {
    let profile = WireFormat::builder()
        .signature_algorithms(&[0x0403, 0x0804])
        .expect("accepted")
        .build()
        .expect("builds");
    assert_eq!(profile.tls_spec().signature_algorithms, [0x0403, 0x0804]);
    let refused = WireFormat::builder().signature_algorithms(&[0x0904]);
    assert!(matches!(
        refused,
        Err(WireFormatError::Tls(TlsSpecError::UnsupportedSigalg {
            id: 0x0904,
            ..
        }))
    ));
}

#[test]
fn a_custom_akamai_string_replaces_the_http2_start_and_keeps_the_headers_priority() {
    let akamai = "1:65536;4:131072;5:16384|12517377|0|m,p,a,s";
    let base = chrome();
    let profile = WireFormat::builder()
        .akamai(akamai)
        .expect("accepted")
        .build()
        .expect("builds");
    assert_eq!(profile.h2_spec().akamai().to_string(), akamai);
    assert_eq!(
        profile.h2_spec().headers_priority,
        base.h2_spec().headers_priority
    );
    assert_eq!(profile.tls_spec(), base.tls_spec());

    let with_priority_frames = "1:65536;4:131072;5:16384|12517377|3:0:0:201,5:0:0:101|m,p,a,s";
    let with_priorities = WireFormat::builder()
        .akamai(with_priority_frames)
        .expect("rama supports standalone PRIORITY frames")
        .build()
        .expect("builds");
    assert_eq!(with_priorities.h2_spec().priority_frames.len(), 2);
}

#[test]
fn http2_settings_the_stack_cannot_send_are_refused_by_name() {
    let grease = WireFormat::builder().akamai("2570:1;4:1048576|0|0|m,a,s,p");
    assert!(matches!(
        grease,
        Err(WireFormatError::Http2(H2SpecError::UnsupportedSetting(
            2570
        )))
    ));
    let no_window = WireFormat::builder().akamai("1:4096|0|0|m,a,s,p");
    assert!(matches!(
        no_window,
        Err(WireFormatError::Http2(H2SpecError::SettingAlwaysSent(4)))
    ));
    let big_window = WireFormat::builder().akamai("4:65535|2147483647|0|m,a,s,p");
    assert!(matches!(
        big_window,
        Err(WireFormatError::Http2(H2SpecError::WindowUpdate(_)))
    ));
}
#[test]
fn a_fingerprint_given_to_the_builder_replaces_the_bases_identity() {
    let fingerprint = Fingerprint::randomized_with_major(OsType::Macos, 11, 155)
        .to_builder()
        .user_agent("Custom/1.0")
        .accept_languages("fr-FR,fr;q=0.8")
        .build()
        .expect("builds");
    let profile = WireFormat::builder()
        .fingerprint(&fingerprint)
        .expect("a user agent")
        .build()
        .expect("builds");
    assert_eq!(profile.client_headers().user_agent, "Custom/1.0");
    assert_eq!(
        profile.client_headers().accept_language.as_deref(),
        Some("fr-FR,fr;q=0.8")
    );
    assert_eq!(
        profile.tls_spec(),
        chrome().tls_spec(),
        "the TLS stays the base's"
    );
    let rendered = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http1)
        .expect("renders");
    let get = |name: &str| {
        rendered
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(get("user-agent"), Some("Custom/1.0"));
    assert_eq!(get("accept-language"), Some("fr-FR,fr;q=0.8"));
}

#[test]
fn header_inputs_change_names_order_and_values() {
    let profile = WireFormat::builder()
        .header(
            RequestShape::Document,
            "X-Extra",
            HeaderSource::Literal("1".to_owned()),
        )
        .header(
            RequestShape::Document,
            "accept",
            HeaderSource::Literal("text/plain".to_owned()),
        )
        .without_header(RequestShape::Document, "Sec-Fetch-User")
        .header_order(RequestShape::Document, ["Accept-Language", "User-Agent"])
        .build()
        .expect("builds");
    let rendered = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http1)
        .expect("renders");
    let names: Vec<&str> = rendered.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names.first(), Some(&"Accept-Language"));
    assert_eq!(names.get(1), Some(&"User-Agent"));
    assert_eq!(names.last(), Some(&"X-Extra"));
    assert!(!names.contains(&"Sec-Fetch-User"));
    let accept = rendered
        .iter()
        .find(|(name, _)| name == "Accept")
        .expect("kept");
    assert_eq!(accept.1, "text/plain");
}

#[test]
fn header_inputs_that_cannot_be_sent_are_refused_by_name() {
    let reserved = WireFormat::builder()
        .header(
            RequestShape::Document,
            "Host",
            HeaderSource::Literal("x".to_owned()),
        )
        .build();
    assert!(matches!(reserved, Err(WireFormatError::Headers(_))));
    let unknown = WireFormat::builder()
        .header_order(RequestShape::Fetch, ["X-Missing"])
        .build();
    assert_eq!(
        unknown,
        Err(WireFormatError::UnknownHeader("X-Missing".to_owned()))
    );
}

#[test]
fn the_base_can_be_named_and_the_header_lists_replaced_as_a_whole() {
    let replacement = crate::network::spec::header_spec::HeaderSpec {
        document: vec![("X-Only".to_owned(), HeaderSource::Literal("1".to_owned()))],
        ..Default::default()
    };
    let profile = WireFormat::builder()
        .base(Browser::Chrome)
        .base_on(Browser::Chrome, OsType::Macos)
        .headers(replacement)
        .build()
        .expect("builds");
    let rendered = profile
        .headers_for(RequestShape::Document, None, WireProtocol::Http1)
        .expect("renders");
    assert_eq!(rendered, [("X-Only".to_owned(), "1".to_owned())]);
    assert_eq!(profile.source(), "custom over chrome-155-macos");
}

#[test]
fn a_base_with_no_capture_is_refused_when_the_builder_needs_it() {
    let error = WireFormat::builder()
        .base_on(Browser::Chrome, OsType::Ios)
        .build()
        .expect_err("Chrome on iOS is not measured");
    assert!(matches!(
        error,
        WireFormatError::Measurement(WireMeasurementError::NotMeasured { .. })
    ));
}

#[test]
fn the_client_builder_accepts_every_measured_and_custom_profile() {
    for entry in measurement::all() {
        let profile = WireFormat::from_measured(entry)
            .unwrap_or_else(|err| panic!("from_measured {} failed: {err}", entry.file_stem()));
        profile
            .client_builder()
            .unwrap_or_else(|err| panic!("client_builder {} failed: {err}", entry.file_stem()))
            .build()
            .unwrap_or_else(|err| panic!("client build {} failed: {err}", entry.file_stem()));
    }
    let custom = WireFormat::builder()
        .ja3(&base_ja3())
        .expect("accepted")
        .akamai("1:65536;4:131072;5:16384|12517377|0|m,p,a,s")
        .expect("accepted")
        .build()
        .expect("builds");
    custom
        .client_builder()
        .expect("builds")
        .build()
        .expect("a client");
}
