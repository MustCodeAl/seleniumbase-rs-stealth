//! Offline multi-browser stealth, worker script, header, and wire-profile tests.
//!
//! Covers Firefox (desktop + Android), Edge, Brave, Opera, Vivaldi, and Safari
//! (macOS + iOS) without requiring real browser binaries on the host.

use seleniumbase_rs_stealth::client::{StealthLayer, StealthPlan, StealthScriptBundle};
use seleniumbase_rs_stealth::identity::fingerprint::{BrowserBrand, Fingerprint, OsType};
use seleniumbase_rs_stealth::network::mitm::FirefoxMitmPolicy;
use seleniumbase_rs_stealth::network::spec::header_spec::{ClientHeaders, RequestShape};
use seleniumbase_rs_stealth::network::tls_server::EphemeralCa;
use seleniumbase_rs_stealth::network::wire::{WireFormat, WireProtocol};

fn assert_worker_script_safe(worker: &str, label: &str) {
    assert!(
        worker.contains("WorkerNavigator"),
        "{label}: worker script should target WorkerNavigator"
    );
    assert!(
        worker.contains("hardwareConcurrency"),
        "{label}: worker script should patch hardwareConcurrency"
    );
    assert!(
        worker.contains("WebGLRenderingContext"),
        "{label}: worker script should patch WebGLRenderingContext"
    );
    assert!(
        !worker.contains("window."),
        "{label}: worker script must not touch window"
    );
    assert!(
        !worker.contains("document."),
        "{label}: worker script must not touch document"
    );
}

fn assert_no_sec_ch_ua(headers: &ClientHeaders, wire_headers: &[(String, String)], label: &str) {
    assert!(
        headers.sec_ch_ua.is_none()
            && headers.sec_ch_ua_mobile.is_none()
            && headers.sec_ch_ua_platform.is_none(),
        "{label}: ClientHeaders should carry zero Sec-CH-UA fields: {headers:?}"
    );
    for (name, _) in wire_headers {
        assert!(
            !name.to_ascii_lowercase().starts_with("sec-ch-ua"),
            "{label}: unexpected Client Hints wire header {name}"
        );
    }
}

#[test]
fn firefox_desktop_and_android_stealth_scripts_headers_and_mitm_policy() {
    for (label, fp, os) in [
        (
            "firefox_desktop",
            Fingerprint::firefox_desktop(),
            OsType::Windows,
        ),
        (
            "firefox_android",
            Fingerprint::firefox_android(),
            OsType::Android,
        ),
    ] {
        let report = fp.validate();
        assert!(
            report.is_coherent(),
            "{label} should be coherent: {:?}",
            report.errors
        );

        let bundle = StealthScriptBundle::new(&fp);
        let script = bundle.script();
        assert!(script.contains("delete navProto.userAgentData"), "{label}");
        assert!(script.contains("oscpu"), "{label}");
        if os != OsType::Android {
            assert!(script.contains("buildID"), "{label}");
        }
        assert_worker_script_safe(bundle.worker_script(), label);

        let headers = ClientHeaders::from_fingerprint(&fp)
            .unwrap_or_else(|| panic!("{label}: expected ClientHeaders"));
        let wire = WireFormat::for_brand(BrowserBrand::Firefox, os)
            .unwrap_or_else(|err| panic!("{label}: Firefox wire profile failed: {err}"));
        wire.validate()
            .unwrap_or_else(|err| panic!("{label}: wire profile validation failed: {err}"));
        let wire_headers = wire
            .headers_for(RequestShape::Document, None, WireProtocol::Http2)
            .unwrap_or_else(|err| panic!("{label}: headers_for failed: {err}"));
        assert_no_sec_ch_ua(&headers, &wire_headers, label);

        let plan = StealthPlan::new(&fp);
        assert_eq!(plan.worker_script(), bundle.worker_script());
    }

    let ca = EphemeralCa::generate().expect("ephemeral CA builds");
    let policy = FirefoxMitmPolicy::from_ca(&ca).expect("Firefox MITM policy builds");
    assert!(policy.ca_pem().contains("BEGIN CERTIFICATE"));
    let doc = policy.policy_json(std::path::Path::new("/tmp/sbrs-ca.pem"));
    assert!(doc.contains("Certificates"));
    assert!(doc.contains("/tmp/sbrs-ca.pem"));
}

#[test]
fn edge_brave_opera_vivaldi_stealth_scripts_client_hints_and_wire_profiles() {
    let forks = [
        (
            "edge",
            Fingerprint::edge_desktop(),
            BrowserBrand::Edge,
            "Microsoft Edge",
            false,
        ),
        (
            "brave",
            Fingerprint::brave_desktop(),
            BrowserBrand::Brave,
            "Brave",
            true,
        ),
        (
            "opera",
            Fingerprint::opera_desktop(),
            BrowserBrand::Opera,
            "Opera",
            false,
        ),
        (
            "vivaldi",
            Fingerprint::vivaldi_desktop(),
            BrowserBrand::Vivaldi,
            "Chromium",
            false,
        ),
    ];

    for (label, fp, brand, expected_brand_token, expects_gpc) in forks {
        let report = fp.validate();
        assert!(
            report.is_coherent(),
            "{label} should be coherent: {:?}",
            report.errors
        );

        let bundle = StealthScriptBundle::new(&fp);
        let script = bundle.script();
        assert!(script.contains("window.chrome"), "{label}");
        assert!(script.contains(expected_brand_token), "{label}");
        if expects_gpc {
            assert!(script.contains("isBrave"), "{label}");
        } else {
            assert!(!script.contains("isBrave"), "{label}");
        }
        assert_worker_script_safe(bundle.worker_script(), label);

        let headers = ClientHeaders::from_fingerprint(&fp)
            .unwrap_or_else(|| panic!("{label}: expected ClientHeaders"));
        let sec_ch_ua = headers
            .sec_ch_ua
            .as_deref()
            .unwrap_or_else(|| panic!("{label}: expected sec_ch_ua"));
        assert!(
            sec_ch_ua.contains(expected_brand_token),
            "{label}: expected sec_ch_ua containing {expected_brand_token}, got {sec_ch_ua}"
        );

        let wire = WireFormat::for_brand(brand, OsType::Windows)
            .unwrap_or_else(|err| panic!("{label} wire profile failed: {err}"));
        wire.validate()
            .unwrap_or_else(|err| panic!("{label} wire validation failed: {err}"));
        let wire_headers = wire
            .headers_for(RequestShape::Document, None, WireProtocol::Http2)
            .unwrap_or_else(|err| panic!("{label}: headers_for failed: {err}"));
        if expects_gpc {
            assert!(
                wire_headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("sec-gpc") && v == "1"),
                "{label}: expected Sec-GPC: 1, got {wire_headers:?}"
            );
        }
    }
}

#[test]
fn safari_macos_and_ios_stealth_scripts_headers_and_wire_profiles() {
    for (label, fp, os) in [
        ("safari_macos", Fingerprint::safari_macos(), OsType::Macos),
        ("safari_ios", Fingerprint::ios_mobile_safari(), OsType::Ios),
    ] {
        let report = fp.validate();
        assert!(
            report.is_coherent(),
            "{label} should be coherent: {:?}",
            report.errors
        );

        let layer = StealthLayer::new(fp.clone());
        assert!(layer.fingerprint().is_some());

        let bundle = StealthScriptBundle::new(&fp);
        let script = bundle.script();
        assert!(script.contains("Apple Computer, Inc."), "{label}");
        assert!(script.contains("delete navProto.userAgentData"), "{label}");
        assert_worker_script_safe(bundle.worker_script(), label);

        let headers = ClientHeaders::from_fingerprint(&fp)
            .unwrap_or_else(|| panic!("{label}: expected ClientHeaders"));
        let wire = WireFormat::for_brand(BrowserBrand::Safari, os)
            .unwrap_or_else(|err| panic!("{label} wire profile failed: {err}"));
        wire.validate()
            .unwrap_or_else(|err| panic!("{label} wire validation failed: {err}"));
        let wire_headers = wire
            .headers_for(RequestShape::Document, None, WireProtocol::Http2)
            .unwrap_or_else(|err| panic!("{label}: headers_for failed: {err}"));
        assert_no_sec_ch_ua(&headers, &wire_headers, label);
    }
}
