//! Loopback TLS and HTTP/2 wire proof for Firefox, Safari, Edge, Brave, Opera, and Vivaldi,
//! plus captured-probe fixture coherence (`probe_firefox_linux.json`, `probe_safari_ios.json`).

use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs_stealth::identity::capture::CapturedFingerprint;
use seleniumbase_rs_stealth::identity::fingerprint::{BrowserBrand, Fingerprint, OsType};
use seleniumbase_rs_stealth::network::spec::header_spec::RequestShape;
use seleniumbase_rs_stealth::network::wire::{WireFormat, WireProtocol};
use serde_json::Value;

use crate::exchange::{Via, exchange};
use crate::server::Served;

async fn send(profile: &WireFormat) -> Served {
    exchange(
        profile,
        RequestShape::Document,
        WireProtocol::Http2,
        Via::Negotiated,
    )
    .await
}

fn assert_no_client_hints(preface: &seleniumbase_rs_stealth::network::spec::h2_frames::H2Preface) {
    for name in ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"] {
        assert!(
            preface.header(name).is_none(),
            "non-Chromium browser leaked {name}"
        );
    }
}

#[tokio::test]
async fn firefox_157_wire_profile_sends_zstd_stream_3_and_zero_client_hints() {
    let profile = WireFormat::for_system(Browser::Firefox, OsType::Windows)
        .expect("Firefox 157 Windows measured");
    let served = send(&profile).await;

    assert_eq!(served.hello.cert_compression, vec![1, 2, 3]);
    assert_eq!(served.hello.record_size_limit, Some(16385));
    assert!(!served.hello.has_grease());

    let preface = served.h2();
    assert_eq!(preface.request_stream_id, 3);
    assert_eq!(preface.headers_priority, profile.h2_spec().headers_priority);
    assert_eq!(
        preface.akamai().expect("akamai").to_string(),
        "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s"
    );
    assert!(
        preface
            .header("user-agent")
            .is_some_and(|ua| ua.contains("Firefox/157.0"))
    );
    assert_no_client_hints(preface);
}

#[tokio::test]
async fn safari_26_macos_and_ios_send_webkit_tls_h2_and_zero_client_hints() {
    for (os, expected_ua_token) in [
        (OsType::Macos, "Version/26.0.1 Safari/605.1.15"),
        (OsType::Ios, "Version/26.0 Mobile/15E148 Safari/604.1"),
    ] {
        let profile = WireFormat::for_system(Browser::Safari, os).expect("Safari 26 measured");
        let served = send(&profile).await;

        assert_eq!(served.hello.cert_compression, vec![1], "{os:?}");
        assert!(served.hello.has_grease(), "{os:?}");
        let preface = served.h2();
        assert_eq!(
            preface.akamai().expect("akamai").to_string(),
            "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p",
            "{os:?}"
        );
        assert!(
            preface
                .header("user-agent")
                .is_some_and(|ua| ua.contains(expected_ua_token)),
            "{os:?}: {:?}",
            preface.header("user-agent")
        );
        assert_no_client_hints(preface);
    }
}

#[tokio::test]
async fn edge_brave_opera_and_vivaldi_send_distinct_brand_headers_on_the_wire() {
    let edge = WireFormat::for_brand(BrowserBrand::Edge, OsType::Windows).expect("Edge");
    let edge_seen = send(&edge).await;
    assert!(
        edge_seen
            .h2()
            .header("user-agent")
            .is_some_and(|ua| ua.contains("Edg/157."))
    );
    assert!(
        edge_seen
            .h2()
            .header("sec-ch-ua")
            .is_some_and(|ch| ch.contains("Microsoft Edge"))
    );

    let brave = WireFormat::for_brand(BrowserBrand::Brave, OsType::Windows).expect("Brave");
    let brave_seen = send(&brave).await;
    assert!(
        brave_seen
            .h2()
            .header("sec-ch-ua")
            .is_some_and(|ch| ch.contains("Brave"))
    );
    assert_eq!(brave_seen.h2().header("sec-gpc"), Some("1"));

    let opera = WireFormat::for_brand(BrowserBrand::Opera, OsType::Windows).expect("Opera");
    let opera_seen = send(&opera).await;
    assert!(
        opera_seen
            .h2()
            .header("user-agent")
            .is_some_and(|ua| ua.contains("OPR/139."))
    );
    assert!(
        opera_seen
            .h2()
            .header("sec-ch-ua")
            .is_some_and(|ch| ch.contains("Opera"))
    );

    let vivaldi = WireFormat::from_fingerprint(&Fingerprint::vivaldi_desktop()).expect("Vivaldi");
    let vivaldi_seen = send(&vivaldi).await;
    assert!(vivaldi_seen.h2().header("sec-ch-ua").is_some());
    assert!(
        vivaldi_seen
            .h2()
            .header("user-agent")
            .is_some_and(|ua| ua.contains("Chrome/"))
    );
}

#[tokio::test]
async fn captured_firefox_linux_and_safari_ios_probes_produce_coherent_wire_traffic() {
    for (name, raw_json, expected_kind) in [
        (
            "probe_firefox_linux",
            include_str!("../fixtures/fingerprint/probe_firefox_linux.json"),
            Browser::Firefox,
        ),
        (
            "probe_safari_ios",
            include_str!("../fixtures/fingerprint/probe_safari_ios.json"),
            Browser::Safari,
        ),
    ] {
        let raw: Value = serde_json::from_str(raw_json).expect("valid fixture JSON");
        let captured = CapturedFingerprint::from_probe(&raw, "2026-12-11T00:00:00Z")
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        let profile = WireFormat::from_fingerprint(&captured.fingerprint)
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(profile.kind(), expected_kind, "{name}");

        let served = send(&profile).await;
        let preface = served.h2();
        assert_eq!(
            preface.header("user-agent"),
            captured.fingerprint.user_agent().as_str(),
            "{name}"
        );
        assert_no_client_hints(preface);
    }
}
