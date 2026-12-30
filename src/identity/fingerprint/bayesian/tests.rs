use serde_json::{Value, json};

use super::*;

#[test]
fn bayesian_sampler_produces_coherent_desktop_and_mobile_personas() {
    let desktop = BayesianSampler::sample(
        &SampleConstraints::new()
            .device(DeviceCategory::Desktop)
            .seed(1234),
    )
    .expect("desktop sample");
    assert!(
        !desktop
            .profile
            .os
            .expect("sampled profile sets OS")
            .is_mobile()
    );
    let report = audit_coherence(&desktop);
    assert!(report.is_clean(), "issues: {:?}", report.issues);
    assert_eq!(report.score, 100);

    let mobile = BayesianSampler::sample(
        &SampleConstraints::new()
            .device(DeviceCategory::Mobile)
            .seed(5678),
    )
    .expect("mobile sample");
    assert!(
        mobile
            .profile
            .os
            .expect("sampled profile sets OS")
            .is_mobile()
    );
    assert!(audit_coherence(&mobile).is_clean());
}

#[test]
fn strict_sampler_rejects_impossible_os_device_combination() {
    let err = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Windows])
            .device(DeviceCategory::Mobile)
            .strict(true),
    )
    .expect_err("Windows cannot be mobile in strict mode");
    assert!(matches!(err, FingerprintError::Incoherent { .. }));
}

#[test]
fn header_generator_preserves_browser_wire_order_for_navigation_and_fetch() {
    let fp = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Windows])
            .browsers([BrowserType::Chromium])
            .seed(42),
    )
    .expect("windows chrome");
    let nav = HeaderGenerator::generate(&fp, RequestContext::Navigation, None);
    let names: Vec<&str> = nav.iter().map(|(k, _)| k.as_str()).collect();
    let ua_idx = names
        .iter()
        .position(|n| *n == "User-Agent")
        .expect("expected item in list");
    let accept_idx = names
        .iter()
        .position(|n| *n == "Accept")
        .expect("expected item in list");
    let fetch_idx = names
        .iter()
        .position(|n| *n == "Sec-Fetch-Site")
        .expect("expected item in list");
    assert!(ua_idx < accept_idx && accept_idx < fetch_idx);

    let api = HeaderGenerator::generate(
        &fp,
        RequestContext::CrossOriginApi,
        Some("https://example.com/"),
    );
    assert!(
        api.iter()
            .any(|(k, v)| k == "Sec-Fetch-Site" && v == "cross-site")
    );
    assert!(
        api.iter()
            .any(|(k, v)| k == "Referer" && v == "https://example.com/")
    );

    // Navigation with Referer must not emit contradictory `Sec-Fetch-Site: none`.
    let referred_nav = HeaderGenerator::generate(
        &fp,
        RequestContext::Navigation,
        Some("https://example.com/"),
    );
    assert!(
        referred_nav
            .iter()
            .any(|(k, v)| k == "Sec-Fetch-Site" && v == "cross-site")
    );

    // Safari/iOS must not advertise `zstd` in Accept-Encoding.
    let ios = BayesianSampler::sample(&SampleConstraints::new().os([OsType::Ios]).seed(9))
        .expect("ios safari");
    let ios_headers = HeaderGenerator::generate(&ios, RequestContext::Navigation, None);
    assert!(
        ios_headers
            .iter()
            .any(|(k, v)| k == "Accept-Encoding" && v == "gzip, deflate, br")
    );
    let pw_ios = FingerprintConverter::to_playwright_context_options(&ios);
    assert_eq!(pw_ios["isMobile"], true);
    assert_eq!(pw_ios["hasTouch"], true);
}

#[test]
fn converter_emits_cdp_commands_and_launch_args_and_auditor_catches_contradictions() {
    let mut fp = BayesianSampler::sample(&SampleConstraints::new().os([OsType::Macos]).seed(7))
        .expect("macos sample");
    let cdp = FingerprintConverter::to_cdp_commands(&fp);
    assert!(
        cdp.iter()
            .any(|(m, _)| m == "Emulation.setUserAgentOverride")
    );
    assert!(
        cdp.iter()
            .any(|(m, _)| m == "Emulation.setDeviceMetricsOverride")
    );
    let args = FingerprintConverter::to_chromium_launch_args(&fp);
    assert!(args.iter().any(|a| a.starts_with("--window-size=")));

    fp.gpu.renderer = "ANGLE (NVIDIA Direct3D11)".to_owned();
    let report = audit_coherence(&fp);
    assert!(!report.is_clean());
    assert!(report.score < 100);
}

#[test]
fn sample_with_headers_and_playwright_and_json_converters_work() {
    let constraints = SampleConstraints::new()
        .os([OsType::Windows])
        .browsers([BrowserType::Chromium])
        .seed(99);
    let (fp, headers) =
        BayesianSampler::sample_with_headers(&constraints, RequestContext::Navigation)
            .expect("sample with headers");
    assert!(headers.iter().any(|(k, _)| k == "User-Agent"));
    assert!(headers.iter().any(|(k, _)| k == "Sec-Fetch-Mode"));

    let pw = FingerprintConverter::to_playwright_context_options(&fp);
    assert!(pw.get("userAgent").is_some());
    assert_eq!(pw["viewport"]["width"], json!(fp.display.width));
    assert_eq!(pw["viewport"]["height"], json!(fp.display.height));
    assert_eq!(pw["deviceScaleFactor"], json!(fp.display.pixel_ratio));
    assert!(pw.get("locale").is_some());
    assert!(pw.get("timezoneId").is_some());
    assert!(pw.get("colorScheme").is_some());
    assert!(pw.get("extraHTTPHeaders").is_some());

    let pretty = FingerprintConverter::to_json_pretty(&fp).expect("pretty json");
    let parsed: Value = serde_json::from_str(&pretty).expect("valid json");
    assert!(parsed.get("profile").is_some());
    assert!(parsed.get("display").is_some());
}

#[test]
fn sampler_covers_batch_os_variants_version_validation_and_coherence_checks() {
    let bad_ver = BayesianSampler::sample(&SampleConstraints::new().version_range(150, 140))
        .expect_err("min > max must fail");
    assert!(matches!(bad_ver, FingerprintError::Incoherent { .. }));

    let ios_chrome = SampleConstraints::new()
        .os([OsType::Ios])
        .browsers([BrowserType::Chromium])
        .strict(true);
    assert!(BayesianSampler::sample(&ios_chrome).is_err());

    let ios_fallback = BayesianSampler::sample(&ios_chrome.strict(false)).expect("fallback");
    assert_eq!(
        ios_fallback.profile.browser,
        Some(BrowserType::MobileSafari)
    );

    let win_mobile_fallback = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Windows])
            .device(DeviceCategory::Mobile)
            .strict(false),
    )
    .expect("non-strict fallback");
    assert_eq!(win_mobile_fallback.profile.os, Some(OsType::Windows));

    let constraints = SampleConstraints::new()
        .os([OsType::Linux, OsType::Android])
        .locales(vec!["de-DE".to_owned()])
        .screen(ScreenConstraints::new().min_width(1000).max_width(2000))
        .seed(101);
    let mut with_tz = constraints.clone();
    with_tz.timezone = Some("Europe/Berlin".to_owned());
    with_tz.color_scheme = Some(ColorScheme::Dark);
    let batch = BayesianSampler::sample_batch(&with_tz, 4).expect("batch");
    assert_eq!(batch.len(), 4);
    assert_eq!(batch[0].profile.timezone.as_deref(), Some("Europe/Berlin"));
    assert_eq!(batch[0].profile.color_scheme, Some(ColorScheme::Dark));

    let fetch_hdrs = HeaderGenerator::generate(&batch[0], RequestContext::Fetch, None);
    assert!(
        fetch_hdrs
            .iter()
            .any(|(k, v)| k == "Sec-Fetch-Mode" && v == "cors")
    );
    let sub_hdrs = HeaderGenerator::generate(&batch[0], RequestContext::Subresource, None);
    assert!(
        sub_hdrs
            .iter()
            .any(|(k, v)| k == "Sec-Fetch-Dest" && v == "script")
    );

    let mut bad_win = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Windows])
            .browsers([BrowserType::Chromium])
            .seed(11),
    )
    .expect("win");
    bad_win.profile.platform = Some("MacIntel".to_owned());
    bad_win.gpu.renderer = "Apple M3".to_owned();
    if let Some(ch) = bad_win.profile.client_hints.as_mut() {
        ch.platform = "macOS".to_owned();
    }
    let report = audit_coherence(&bad_win);
    assert!(report.issues.len() >= 3);
    assert!(report.score < 50);

    let mut bad_mac = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Macos])
            .browsers([BrowserType::Chromium])
            .seed(12),
    )
    .expect("mac");
    bad_mac.profile.platform = Some("Win32".to_owned());
    if let Some(ch) = bad_mac.profile.client_hints.as_mut() {
        ch.platform = "Windows".to_owned();
    }
    let mac_report = audit_coherence(&bad_mac);
    assert!(mac_report.issues.len() >= 2);
}

#[test]
fn macos_sampling_includes_weighted_safari_and_gecko_header_profile() {
    let mut saw_safari = false;
    let mut saw_chromium = false;
    let mut saw_firefox = false;
    for seed in 1_u64..80 {
        let fp = BayesianSampler::sample(&SampleConstraints::new().os([OsType::Macos]).seed(seed))
            .expect("macos sample");
        assert!(audit_coherence(&fp).is_clean());
        match fp.profile.browser {
            Some(BrowserType::Safari) => {
                saw_safari = true;
                assert_eq!(fp.profile.browser_brand, Some(BrowserBrand::Safari));
                assert!(fp.profile.client_hints.is_none());
                assert!(fp.profile.device_memory.is_none());
            }
            Some(BrowserType::Chromium) => saw_chromium = true,
            Some(BrowserType::Firefox) => {
                saw_firefox = true;
                assert_eq!(fp.profile.browser_brand, Some(BrowserBrand::Firefox));
                assert!(fp.profile.client_hints.is_none());
                assert!(fp.profile.device_memory.is_none());
            }
            _ => {}
        }
    }
    assert!(saw_safari, "macOS sampler should sample weighted Safari");
    assert!(saw_chromium, "macOS sampler should sample Chromium");
    assert!(saw_firefox, "macOS sampler should sample Firefox");

    let gecko = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Windows])
            .browsers([BrowserType::Firefox])
            .seed(7),
    )
    .expect("gecko sample");
    let nav = HeaderGenerator::generate(&gecko, RequestContext::Navigation, None);
    assert!(!nav.iter().any(|(k, _)| k.starts_with("Sec-CH-UA")));
    assert!(nav.iter().any(|(k, v)| k == "TE" && v == "trailers"));
    let accept = nav
        .iter()
        .find(|(k, _)| k == "Accept")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(
        accept,
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    );
    assert!(!accept.contains("image/avif"));
    assert!(!accept.contains("image/webp"));
    assert!(!accept.contains("image/apng"));
}

#[test]
fn chromium_brand_sampling_covers_all_brands_respecting_os_compatibility() {
    use std::collections::HashSet;

    let mut seen_brands = HashSet::new();
    for seed in 1_u64..200 {
        let fp = BayesianSampler::sample(
            &SampleConstraints::new()
                .os([OsType::Windows])
                .browsers([BrowserType::Chromium])
                .seed(seed),
        )
        .expect("win chromium");
        assert!(audit_coherence(&fp).is_clean());
        if let Some(brand) = fp.profile.browser_brand {
            seen_brands.insert(brand);
        }
    }
    for expected in [
        BrowserBrand::Chrome,
        BrowserBrand::Edge,
        BrowserBrand::Brave,
        BrowserBrand::Opera,
        BrowserBrand::Vivaldi,
    ] {
        assert!(
            seen_brands.contains(&expected),
            "expected {expected:?} among sampled Windows Chromium brands: {seen_brands:?}"
        );
    }

    // Android Chromium respects OS compatibility (never samples desktop-only Vivaldi).
    for seed in 1_u64..120 {
        let fp = BayesianSampler::sample(
            &SampleConstraints::new()
                .os([OsType::Android])
                .browsers([BrowserType::Chromium])
                .seed(seed),
        )
        .expect("android chromium");
        assert_ne!(fp.profile.browser_brand, Some(BrowserBrand::Vivaldi));
    }

    // Explicit Safari + Edge strict contradiction returns error.
    let bad = BayesianSampler::sample(
        &SampleConstraints::new()
            .os([OsType::Ios])
            .brands([BrowserBrand::Edge])
            .strict(true),
    );
    assert!(bad.is_err());
}
