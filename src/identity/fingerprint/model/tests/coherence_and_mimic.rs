use super::super::super::*;
use super::built;

/// A report for a persona with `os` and the WebGL strings given, and nothing else.
fn graphics_report(os: OsType, vendor: &str, renderer: &str) -> CoherenceReport {
    built(Fingerprint::builder().os_type(os).webgl((vendor, renderer))).validate()
}

#[test]
fn a_renderer_from_another_operating_systems_graphics_api_is_an_error() {
    let direct3d = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)";
    let metal = "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)";
    let mesa = "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)";
    for (os, vendor, renderer, ok) in [
        (OsType::Windows, "Google Inc. (NVIDIA)", direct3d, true),
        (OsType::Linux, "Google Inc. (NVIDIA)", direct3d, false),
        (OsType::Macos, "Google Inc. (NVIDIA)", direct3d, false),
        (OsType::Android, "Google Inc. (NVIDIA)", direct3d, false),
        (OsType::Ios, "Google Inc. (NVIDIA)", direct3d, false),
        (OsType::Macos, "Google Inc. (Apple)", metal, true),
        (OsType::Ios, "Apple Inc.", "Apple GPU", true),
        (OsType::Windows, "Google Inc. (Apple)", metal, false),
        (OsType::Linux, "Google Inc. (Apple)", metal, false),
        (OsType::Android, "Apple Inc.", "Apple GPU", false),
        (OsType::Linux, "Google Inc. (Intel)", mesa, true),
        (OsType::Windows, "Google Inc. (Intel)", mesa, false),
        (OsType::Android, "Qualcomm", "Adreno (TM) 740", true),
        (OsType::Android, "ARM", "Mali-G715", true),
        (OsType::Windows, "Qualcomm", "Adreno (TM) 740", false),
        (OsType::Ios, "ARM", "Mali-G715", false),
        (
            OsType::Windows,
            "Imagination Technologies",
            "PowerVR Rogue GE8320",
            false,
        ),
    ] {
        let report = graphics_report(os, vendor, renderer);
        let flagged = report.errors.iter().any(|e| e.contains("WebGL"));
        assert_eq!(!flagged, ok, "{os:?} {renderer}: {:?}", report.errors);
    }
}

#[test]
fn a_safari_persona_must_not_claim_chrome() {
    let chrome_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Chrome/155.0.0.0 Mobile/15E148 Safari/604.1";
    let fp = built(
        Fingerprint::builder()
            .browser_type(BrowserType::MobileSafari)
            .os_type(OsType::Ios)
            .user_agent(chrome_ua)
            .max_touch_points(5),
    );
    let report = fp.validate();
    assert!(
        report.errors.iter().any(|e| e.contains("Chrome/")),
        "{:?}",
        report.errors
    );

    assert!(
        Fingerprint::ios_mobile_safari()
            .validate()
            .errors
            .is_empty()
    );
    let firefox = built(
        Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Linux)
            .user_agent("Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"),
    );
    assert!(firefox.validate().errors.is_empty());
}

#[test]
fn a_locale_from_another_country_than_the_time_zone_is_a_warning() {
    let warns = |locale: &str, zone: &str| {
        built(
            Fingerprint::builder()
                .locale(locale)
                .timezone(zone)
                .geolocation((0.0, 0.0)),
        )
        .validate()
        .warnings
        .iter()
        .any(|w| w.contains("time zone"))
    };
    assert!(warns("de-DE", "Asia/Tokyo"));
    assert!(warns("ja-JP", "America/New_York"));
    assert!(!warns("de-DE", "Europe/Berlin"));
    assert!(!warns("en-US", "America/Chicago"));
    assert!(!warns("en-US", "Pacific/Honolulu"));
    assert!(!warns("en", "Asia/Tokyo"));
}

#[test]
fn a_time_zone_without_a_position_is_a_warning_only_when_permissions_are_granted() {
    let warns = |builder: FingerprintBuilder| {
        built(builder)
            .validate()
            .warnings
            .iter()
            .any(|w| w.contains("without geolocation"))
    };
    let granting = || {
        Fingerprint::builder()
            .timezone("Europe/Berlin")
            .grant_permissions(true)
    };
    assert!(warns(granting()));
    assert!(!warns(granting().geolocation(Spoof::Off)));
    assert!(!warns(granting().geolocation((52.5, 13.4))));
    assert!(!warns(Fingerprint::builder().timezone("Europe/Berlin")));
}

#[test]
fn the_presets_leave_the_position_natural_and_ios_claims_no_memory_or_hints() {
    for preset in [
        Fingerprint::windows_desktop(),
        Fingerprint::edge_desktop(),
        Fingerprint::macos_desktop(),
        Fingerprint::linux_desktop(),
        Fingerprint::android_mobile(),
        Fingerprint::ios_mobile_safari(),
    ] {
        assert!(preset.geolocation().is_natural());
        assert!(preset.timezone().is_value());
    }
    let ios = Fingerprint::ios_mobile_safari();
    assert!(ios.device_memory().is_natural());
    assert!(ios.client_hints().is_off());
}

#[test]
fn the_default_fingerprint_is_the_one_a_builder_with_nothing_set_builds() {
    assert_eq!(Fingerprint::default(), built(Fingerprint::builder()));
}

#[test]
fn json_without_an_os_type_takes_it_from_the_user_agent() {
    let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";
    let fp: Fingerprint = serde_json::from_value(serde_json::json!({ "user_agent": mac }))
        .expect("a fingerprint without an os_type");
    assert_eq!(fp.os_type(), OsType::Macos);
    assert_eq!(fp.platform().as_str(), Some("MacIntel"));
    let kept: Fingerprint =
        serde_json::from_value(serde_json::json!({ "os_type": "Windows", "user_agent": mac }))
            .expect("a fingerprint with an os_type");
    assert_eq!(kept.os_type(), OsType::Windows);
    let round: Fingerprint =
        serde_json::from_str(&serde_json::to_string(&fp).expect("serialises")).expect("reads back");
    assert_eq!(round, fp);
}

#[test]
fn a_screen_of_no_pixels_is_an_error() {
    let report = built(Fingerprint::builder().screen(0, 1080)).validate();
    assert!(report.errors.iter().any(|e| e.contains("screen")));
}

#[test]
fn client_hints_validation_catches_platform_mobile_form_factors_and_version_mismatches() {
    let mut hints = randomize::chromium_hints(157);
    hints.platform = "Linux".to_owned();
    hints.mobile = true;
    hints.form_factors = vec!["Mobile".to_owned()];

    let mismatched = built(
        Fingerprint::builder()
            .os_type(OsType::Windows)
            .core_version(155)
            .user_agent(randomize::edge_user_agent_for_os(OsType::Windows, 155))
            .platform("Win32")
            .client_hints(hints),
    );
    let report = mismatched.validate();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("client hints platform")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("client hints mobile=true")),
        "{:?}",
        report.warnings
    );
    assert!(
        report.warnings.iter().any(|w| w.contains("form_factors")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("core_version 155")),
        "{:?}",
        report.warnings
    );
    assert!(
        report.warnings.iter().any(|w| w.contains("Edg/")),
        "{:?}",
        report.warnings
    );

    let mut clean_edge_hints = randomize::edge_hints(157);
    clean_edge_hints.platform = "Windows".to_owned();
    clean_edge_hints.platform_version = "15.0.0".to_owned();
    clean_edge_hints.architecture = "x86".to_owned();
    clean_edge_hints.bitness = "64".to_owned();
    let coherent_edge = built(
        Fingerprint::builder()
            .os_type(OsType::Windows)
            .core_version(157)
            .user_agent(randomize::edge_user_agent_for_os(OsType::Windows, 157))
            .platform("Win32")
            .client_hints(clean_edge_hints),
    );
    assert!(
        coherent_edge.validate().warnings.is_empty(),
        "{:?}",
        coherent_edge.validate().warnings
    );
}

#[test]
fn draw_random_anchors_locale_to_timezone_and_rejects_random_proxy() {
    let fp = Fingerprint::builder()
        .os_type(OsType::Windows)
        .timezone("Europe/Berlin")
        .locale(Spoof::Random)
        .geolocation(Spoof::Random)
        .user_agent(Spoof::Random)
        .build()
        .expect("pinned timezone resolves matching random locale");
    assert_eq!(fp.locale().as_str(), Some("de-DE"));
    assert!(fp.geolocation().value().is_some());
    assert!(fp.user_agent().as_str().is_some());

    let err = Fingerprint::builder()
        .oscpu(Spoof::Random)
        .build()
        .expect_err("oscpu cannot be randomly drawn");
    assert!(matches!(
        err,
        FingerprintError::NoRandomValue { setting: "oscpu" }
    ));
}

#[test]
fn browser_type_and_brand_engine_helpers_classify_families() {
    assert!(BrowserType::Chromium.is_chromium());
    assert!(!BrowserType::Chromium.is_gecko());
    assert!(!BrowserType::Chromium.is_webkit());

    assert!(BrowserType::Firefox.is_gecko());
    assert!(!BrowserType::Firefox.is_chromium());
    assert!(!BrowserType::Firefox.is_webkit());

    assert!(BrowserType::Safari.is_webkit());
    assert!(BrowserType::MobileSafari.is_webkit());
    assert!(!BrowserType::Safari.is_chromium());
    assert!(!BrowserType::MobileSafari.is_gecko());

    for brand in [
        BrowserBrand::Chrome,
        BrowserBrand::Edge,
        BrowserBrand::Brave,
        BrowserBrand::Opera,
        BrowserBrand::Vivaldi,
    ] {
        assert!(brand.is_chromium(), "{brand:?}");
        assert_eq!(brand.browser_type(OsType::Windows), BrowserType::Chromium);
    }
    assert!(BrowserBrand::Firefox.is_gecko());
    assert_eq!(
        BrowserBrand::Firefox.browser_type(OsType::Linux),
        BrowserType::Firefox
    );
    assert!(BrowserBrand::Safari.is_webkit());
    assert_eq!(
        BrowserBrand::Safari.browser_type(OsType::Macos),
        BrowserType::Safari
    );
    assert_eq!(
        BrowserBrand::Safari.browser_type(OsType::Ios),
        BrowserType::MobileSafari
    );
}

#[test]
fn multi_browser_presets_exist_and_validate_without_warnings() {
    let presets = [
        ("firefox_desktop", Fingerprint::firefox_desktop()),
        ("firefox_android", Fingerprint::firefox_android()),
        ("safari_macos", Fingerprint::safari_macos()),
        ("brave_desktop", Fingerprint::brave_desktop()),
        ("opera_desktop", Fingerprint::opera_desktop()),
        ("vivaldi_desktop", Fingerprint::vivaldi_desktop()),
    ];
    for (name, fp) in &presets {
        let report = fp.validate();
        assert!(report.errors.is_empty(), "{name}: {:?}", report.errors);
        assert!(report.warnings.is_empty(), "{name}: {:?}", report.warnings);
        let json = fp.to_json_pretty().expect("serialize");
        let parsed = Fingerprint::from_json(&json).expect("deserialize");
        assert_eq!(&parsed, fp, "{name} round-trip");
    }

    let ff = Fingerprint::firefox_desktop();
    assert_eq!(ff.browser_type(), BrowserType::Firefox);
    assert_eq!(ff.browser_brand(), BrowserBrand::Firefox);
    assert_eq!(ff.oscpu().as_str(), Some("Windows NT 10.0; Win64; x64"));
    assert_eq!(ff.build_id().as_str(), Some("20181001000000"));
    assert!(ff.device_memory().is_natural());
    assert!(ff.client_hints().is_off());
    assert!(ff.battery().is_off());
    assert!(ff.connection().is_off());
    assert!(ff.bluetooth().is_off());

    let ff_android = Fingerprint::firefox_android();
    assert_eq!(ff_android.browser_type(), BrowserType::Firefox);
    assert_eq!(ff_android.os_type(), OsType::Android);
    assert_eq!(ff_android.oscpu().as_str(), Some("Linux aarch64"));
    assert_eq!(ff_android.build_id().as_str(), Some("20181001000000"));
    assert!(
        ff_android
            .max_touch_points()
            .value()
            .is_some_and(|&t| t > 0)
    );
    assert!(ff_android.pixel_ratio().value().is_some_and(|&d| d >= 2.0));
    assert!(ff_android.client_hints().is_off());

    let safari = Fingerprint::safari_macos();
    assert_eq!(safari.browser_type(), BrowserType::Safari);
    assert_eq!(safari.browser_brand(), BrowserBrand::Safari);
    assert_eq!(safari.os_type(), OsType::Macos);
    assert_eq!(safari.vendor().as_str(), Some("Apple Computer, Inc."));
    assert_eq!(safari.product_sub().as_str(), Some("20030107"));
    assert!(safari.device_memory().is_natural());
    assert!(safari.client_hints().is_off());

    let brave = Fingerprint::brave_desktop();
    assert_eq!(brave.browser_type(), BrowserType::Chromium);
    assert_eq!(brave.browser_brand(), BrowserBrand::Brave);
    assert!(
        brave
            .client_hints()
            .value()
            .is_some_and(|ch| ch.brands.iter().any(|b| b.brand == "Brave"))
    );

    let opera = Fingerprint::opera_desktop();
    assert_eq!(opera.browser_type(), BrowserType::Chromium);
    assert_eq!(opera.browser_brand(), BrowserBrand::Opera);
    assert!(opera.user_agent().as_str().unwrap_or("").contains("OPR/"));

    let vivaldi = Fingerprint::vivaldi_desktop();
    assert_eq!(vivaldi.browser_type(), BrowserType::Chromium);
    assert_eq!(vivaldi.browser_brand(), BrowserBrand::Vivaldi);
}

#[test]
fn mobile_presets_validate_coherently_and_catch_mobile_mismatches() {
    let mobile_presets = [
        (
            "chrome_android",
            Fingerprint::chrome_android(),
            BrowserBrand::Chrome,
            OsType::Android,
        ),
        (
            "edge_android",
            Fingerprint::edge_android(),
            BrowserBrand::Edge,
            OsType::Android,
        ),
        (
            "brave_android",
            Fingerprint::brave_android(),
            BrowserBrand::Brave,
            OsType::Android,
        ),
        (
            "opera_android",
            Fingerprint::opera_android(),
            BrowserBrand::Opera,
            OsType::Android,
        ),
        (
            "firefox_android",
            Fingerprint::firefox_android(),
            BrowserBrand::Firefox,
            OsType::Android,
        ),
        (
            "safari_ios",
            Fingerprint::safari_ios(),
            BrowserBrand::Safari,
            OsType::Ios,
        ),
    ];
    for (name, fp, expected_brand, expected_os) in &mobile_presets {
        let report = fp.validate();
        assert!(report.errors.is_empty(), "{name}: {:?}", report.errors);
        assert!(report.warnings.is_empty(), "{name}: {:?}", report.warnings);
        assert_eq!(fp.browser_brand(), *expected_brand, "{name}");
        assert_eq!(fp.os_type(), *expected_os, "{name}");
        assert!(
            fp.max_touch_points().value().is_some_and(|&t| t > 0),
            "{name}"
        );
        assert!(
            fp.pixel_ratio().value().is_some_and(|&d| d >= 2.0),
            "{name}"
        );
        if fp.browser_type().is_chromium() {
            if let Some(ch) = fp.client_hints().value() {
                assert!(ch.mobile, "{name} mobile client hints");
                assert_eq!(ch.platform, "Android", "{name} platform");
            }
        } else {
            assert!(fp.client_hints().is_off(), "{name} non-Chromium hints off");
        }
    }
    assert_eq!(Fingerprint::chrome_android(), Fingerprint::android_mobile());
    assert_eq!(Fingerprint::safari_ios(), Fingerprint::ios_mobile_safari());

    let bad_mobile = Fingerprint::edge_android()
        .to_builder()
        .screen(1920, 1080)
        .pixel_ratio(1.0)
        .build()
        .expect("builds");
    let report = bad_mobile.validate();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("desktop-sized screen width")),
        "{:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("devicePixelRatio")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn spoof_mimic_resolves_build_machine_place_and_rendering_across_browsers_and_systems() {
    use super::super::super::mimic::{Build, Machine, Place, Rendering, Specimen};

    // Build specimens across Chrome, Firefox, Edge, Safari, and macOS/Windows/Linux.
    let chrome_build = Build::named("chrome-159-macos").expect("chrome build");
    let ff_build = Build::named("firefox-157-linux").expect("firefox build");
    let edge_build = Build::named("edge-159-windows").expect("edge build");
    let safari_build = Build::named("safari-26-0-ios").expect("safari build");

    let chrome_fp = Fingerprint::from_specimen_with_seed(chrome_build, 42).expect("chrome mimic");
    assert_eq!(chrome_fp.browser_type(), BrowserType::Chromium);
    assert_eq!(chrome_fp.browser_brand(), BrowserBrand::Chrome);
    assert_eq!(chrome_fp.os_type(), OsType::Macos);
    assert_eq!(chrome_fp.platform().as_str(), Some("MacIntel"));
    assert_eq!(chrome_fp.vendor().as_str(), Some("Google Inc."));
    assert_eq!(chrome_fp.product_sub().as_str(), Some("20030107"));
    assert!(
        chrome_fp
            .user_agent()
            .as_str()
            .is_some_and(|ua| ua.contains("Chrome/159.0.0.0"))
    );
    assert!(
        chrome_fp
            .app_version()
            .as_str()
            .is_some_and(|av| !av.starts_with("Mozilla/") && av.contains("Chrome/159.0.0.0"))
    );
    assert!(chrome_fp.connection().is_value());
    assert!(
        chrome_fp
            .client_hints()
            .value()
            .is_some_and(|ch| ch.platform == "macOS" && ch.ua_full_version == "159.0.8154.59")
    );
    assert_eq!(
        chrome_fp.mimic_of("user_agent"),
        Some(Specimen::Build(chrome_build))
    );

    let ff_fp = Fingerprint::from_specimen_with_seed(ff_build, 7).expect("firefox mimic");
    assert_eq!(ff_fp.browser_type(), BrowserType::Firefox);
    assert_eq!(ff_fp.browser_brand(), BrowserBrand::Firefox);
    assert_eq!(ff_fp.os_type(), OsType::Linux);
    assert_eq!(ff_fp.platform().as_str(), Some("Linux x86_64"));
    assert_eq!(ff_fp.vendor().as_str(), Some(""));
    assert_eq!(ff_fp.product_sub().as_str(), Some("20100101"));
    assert_eq!(ff_fp.oscpu().as_str(), Some("Linux x86_64"));
    assert_eq!(ff_fp.build_id().as_str(), Some("20181001000000"));
    assert!(ff_fp.connection().is_off());
    assert!(ff_fp.client_hints().is_off());

    let edge_fp = Fingerprint::from_specimen_with_seed(edge_build, 9).expect("edge mimic");
    assert_eq!(edge_fp.browser_type(), BrowserType::Chromium);
    assert_eq!(edge_fp.browser_brand(), BrowserBrand::Edge);
    assert_eq!(edge_fp.os_type(), OsType::Windows);
    assert!(
        edge_fp
            .user_agent()
            .as_str()
            .is_some_and(|ua| ua.contains("Edg/159.0.0.0"))
    );
    assert!(edge_fp.client_hints().value().is_some_and(|ch| {
        ch.platform == "Windows" && ch.brands.iter().any(|b| b.brand == "Microsoft Edge")
    }));

    let safari_fp = Fingerprint::from_specimen_with_seed(safari_build, 11).expect("safari mimic");
    assert_eq!(safari_fp.browser_type(), BrowserType::MobileSafari);
    assert_eq!(safari_fp.browser_brand(), BrowserBrand::Safari);
    assert_eq!(safari_fp.os_type(), OsType::Ios);
    assert_eq!(safari_fp.platform().as_str(), Some("iPhone"));
    assert_eq!(safari_fp.vendor().as_str(), Some("Apple Computer, Inc."));
    assert!(safari_fp.connection().is_off());
    assert!(safari_fp.client_hints().is_off());

    // Machine specimens across macOS, Windows, and Linux.
    for (machine_name, expected_os, expected_platform, gpu_needle) in [
        ("macbook-13-m1", OsType::Macos, "MacIntel", "Apple M1"),
        (
            "windows-rtx-4070",
            OsType::Windows,
            "Win32",
            "NVIDIA GeForce RTX 4070",
        ),
        (
            "linux-uhd-630",
            OsType::Linux,
            "Linux x86_64",
            "Mesa Intel(R) UHD Graphics 630",
        ),
    ] {
        let machine = Machine::named(machine_name).expect("machine");
        let fp = Fingerprint::from_specimen_with_seed(machine, 55).expect("machine mimic");
        assert_eq!(fp.os_type(), expected_os);
        assert_eq!(fp.platform().as_str(), Some(expected_platform));
        assert!(fp.hardware_concurrency().is_value());
        assert!(fp.device_memory().is_value());
        assert_eq!(fp.max_touch_points().value(), Some(&0));
        assert!(fp.screen().is_value());
        assert!(fp.avail_screen().is_value());
        assert!(fp.pixel_ratio().is_value());
        assert!(fp.color_depth().is_value());
        assert!(
            fp.webgl_renderer()
                .is_some_and(|renderer| renderer.contains(gpu_needle)),
            "{machine_name} renderer: {:?}",
            fp.webgl_renderer()
        );
        assert!(fp.media_devices().is_value());
        assert!(fp.fonts().is_value());
        assert!(fp.battery().is_value());
        assert!(fp.speech_voices().is_value());
        assert!(fp.bluetooth().is_value());
        assert!(!fp.has_mimics());
        assert_eq!(fp.mimic_of("webgl"), Some(Specimen::Machine(machine)));
    }

    // Place specimens.
    let berlin = Place::named("de-de-berlin").expect("place");
    let place_fp = Fingerprint::from_specimen_with_seed(berlin, 77).expect("place mimic");
    assert_eq!(place_fp.locale().as_str(), Some("de-DE"));
    assert_eq!(place_fp.languages().as_str(), Some("de-DE,de,en-US,en"));
    assert!(
        place_fp
            .accept_languages()
            .as_str()
            .is_some_and(|al| al.starts_with("de-DE,de;q=0.9"))
    );
    assert_eq!(place_fp.timezone().as_str(), Some("Europe/Berlin"));
    assert!(place_fp.geolocation().value().is_some_and(|g| {
        (g.latitude - 52.52).abs() < 0.2 && (g.longitude - 13.405).abs() < 0.2
    }));

    // Shipped Rendering specimen.
    let rendering = Rendering::named("chrome-159-macos-aarch64").expect("shipped rendering");
    let rendering_fp = Fingerprint::from_specimen(rendering).expect("rendering mimic");
    assert_eq!(rendering_fp.os_type(), OsType::Macos);
    assert_eq!(rendering_fp.browser_type(), BrowserType::Chromium);
    assert_eq!(rendering_fp.platform().as_str(), Some("MacIntel"));
    assert_eq!(
        rendering_fp.user_agent().as_str(),
        rendering.recording().user_agent.as_deref()
    );
    assert_eq!(
        rendering_fp.webgl_vendor(),
        rendering.recording().webgl_vendor.as_deref()
    );
    assert_eq!(
        rendering_fp.webgl_renderer(),
        rendering.recording().webgl_renderer.as_deref()
    );
    assert!(rendering_fp.client_hints().is_value());
    assert!(rendering_fp.validate().is_coherent());
    assert!(!rendering_fp.has_mimics());

    // `with_recorded_rendering` convenience method.
    let updated = Fingerprint::macos_desktop()
        .with_recorded_rendering(rendering.recording())
        .expect("with_recorded_rendering");
    assert_eq!(
        updated.webgl_renderer(),
        rendering.recording().webgl_renderer.as_deref()
    );
}

#[test]
fn invalid_mimic_specimen_setting_pairings_are_rejected_by_build_and_validate() {
    use super::super::super::mimic::{Build, Machine, Place};

    let place = Place::named("de-de-berlin").expect("shipped place exists");
    let machine = Machine::named("macbook-13-m1").expect("shipped machine exists");
    let build = Build::named("chrome-159-macos").expect("shipped build exists");

    // `build()` rejects incompatible specimen kinds with `FingerprintError::Incoherent`.
    let bad_webgl = Fingerprint::builder().webgl(Spoof::mimic(place)).build();
    assert!(matches!(
        bad_webgl,
        Err(FingerprintError::Incoherent {
            setting: "webgl",
            ..
        })
    ));

    let bad_timezone = Fingerprint::builder()
        .timezone(Spoof::mimic(machine))
        .build();
    assert!(matches!(
        bad_timezone,
        Err(FingerprintError::Incoherent {
            setting: "timezone",
            ..
        })
    ));

    let bad_proxy = Fingerprint::builder().proxy(Spoof::mimic(build)).build();
    assert!(matches!(
        bad_proxy,
        Err(FingerprintError::Incoherent {
            setting: "proxy",
            ..
        })
    ));

    // Unresolved mimic fields constructed directly are also flagged by `validate()` and
    // materialized by `resolve_mimics()`.
    let unresolved_bad = Fingerprint::builder()
        .webgl(Spoof::mimic(place))
        .build_unresolved();
    assert!(unresolved_bad.has_mimics());
    let report = unresolved_bad.validate();
    assert!(!report.is_coherent());
    assert!(report.errors.iter().any(|err| err.contains("webgl")));

    let unresolved_good = Fingerprint::builder()
        .user_agent(Spoof::mimic(build))
        .timezone(Spoof::mimic(place))
        .geolocation(Spoof::mimic(place))
        .webgl(Spoof::mimic(machine))
        .build_unresolved();
    assert!(unresolved_good.has_mimics());
    assert!(unresolved_good.validate().is_coherent());
    let resolved = unresolved_good
        .resolve_mimics(123)
        .expect("resolve_mimics succeeds");
    assert!(!resolved.has_mimics());
    assert!(resolved.user_agent().as_str().is_some());
    assert_eq!(resolved.timezone().as_str(), Some("Europe/Berlin"));
    assert!(resolved.geolocation().is_value());
    assert!(
        resolved
            .webgl_renderer()
            .is_some_and(|r| r.contains("Apple M1"))
    );
}

#[test]
fn global_privacy_control_supports_natural_value_random_and_rejects_off() {
    let natural = built(Fingerprint::builder());
    assert!(natural.global_privacy_control().is_natural());
    assert!(!natural.is_masked(Dimension::Navigator));

    let enabled = built(Fingerprint::builder().global_privacy_control(true));
    assert_eq!(enabled.global_privacy_control().value(), Some(&true));
    assert!(enabled.is_masked(Dimension::Navigator));

    let disabled = built(Fingerprint::builder().global_privacy_control(false));
    assert_eq!(disabled.global_privacy_control().value(), Some(&false));

    let drawn_a = built(
        Fingerprint::builder()
            .seed(42)
            .global_privacy_control(Spoof::Random),
    );
    let drawn_b = built(
        Fingerprint::builder()
            .seed(42)
            .global_privacy_control(Spoof::Random),
    );
    assert!(drawn_a.global_privacy_control().is_value());
    assert_eq!(
        drawn_a.global_privacy_control(),
        drawn_b.global_privacy_control()
    );

    let brave_drawn = built(
        Fingerprint::builder()
            .browser_brand(BrowserBrand::Brave)
            .seed(7)
            .global_privacy_control(Spoof::Random),
    );
    assert_eq!(brave_drawn.global_privacy_control().value(), Some(&true));

    let off = Fingerprint::builder()
        .global_privacy_control(Spoof::Off)
        .build()
        .expect_err("global_privacy_control cannot be Off");
    assert_eq!(
        off,
        FingerprintError::OffNotAvailable {
            setting: "global_privacy_control",
        }
    );
}
