use super::super::*;
use super::*;

/// Builds, or fails the test with the error.
fn built(builder: FingerprintBuilder) -> Fingerprint {
    builder.build().expect("the builder builds")
}

fn user_agent(fp: &Fingerprint) -> &str {
    fp.user_agent().as_str().unwrap_or_default()
}

#[test]
fn builder_builds_profile() {
    let fp = built(
        Fingerprint::builder()
            .os_type(OsType::Windows)
            .user_agent("UA")
            .screen(1920, 1080)
            .hardware_concurrency(8),
    );

    assert_eq!(fp.os_type(), OsType::Windows);
    assert_eq!(user_agent(&fp), "UA");
    assert_eq!(fp.screen().value().map(|s| s.width), Some(1920));
    assert_eq!(fp.hardware_concurrency().value(), Some(&8));
}

#[test]
fn a_fingerprint_without_settings_leaves_every_setting_natural() {
    let fp = Fingerprint::default();

    for dimension in EVERY_DIMENSION {
        // Only the `toString` mask is on by default, because the others rely on it.
        assert_eq!(
            fp.is_masked(dimension),
            dimension == Dimension::NativeToString,
            "{dimension:?}"
        );
    }
    assert!(fp.user_agent().is_natural() && fp.proxy().is_natural());
}

const EVERY_DIMENSION: [Dimension; 25] = [
    Dimension::MediaFeatures,
    Dimension::Navigator,
    Dimension::Localization,
    Dimension::Timezone,
    Dimension::Keyboard,
    Dimension::Screen,
    Dimension::Graphics,
    Dimension::Fonts,
    Dimension::MediaDevices,
    Dimension::Geolocation,
    Dimension::WebRtc,
    Dimension::Canvas,
    Dimension::Audio,
    Dimension::Battery,
    Dimension::Connection,
    Dimension::Storage,
    Dimension::Speech,
    Dimension::ClientHints,
    Dimension::Proxy,
    Dimension::Ports,
    Dimension::Trackers,
    Dimension::Bluetooth,
    Dimension::ChromeRuntime,
    Dimension::Headless,
    Dimension::NativeToString,
];

#[test]
fn a_value_turns_on_the_dimension_it_belongs_to_and_no_other() {
    let on = |builder: FingerprintBuilder| -> Vec<Dimension> {
        let fp = built(builder);
        EVERY_DIMENSION
            .into_iter()
            .filter(|d| *d != Dimension::NativeToString && fp.is_masked(*d))
            .collect()
    };
    let proxy = ProxyConfig {
        r#type: "http".to_owned(),
        host: "proxy.example".to_owned(),
        port: 8080,
        ..ProxyConfig::default()
    };

    assert_eq!(
        on(Fingerprint::builder().user_agent("UA")),
        [Dimension::Navigator]
    );
    assert_eq!(
        on(Fingerprint::builder().locale("de-DE")),
        [Dimension::Localization, Dimension::Keyboard]
    );
    assert_eq!(
        on(Fingerprint::builder().timezone("Europe/Berlin")),
        [Dimension::Timezone]
    );
    assert_eq!(
        on(Fingerprint::builder().pixel_ratio(2.0)),
        [Dimension::Screen]
    );
    assert_eq!(
        on(Fingerprint::builder().webgl(("V", "R"))),
        [Dimension::Graphics]
    );
    assert_eq!(
        on(Fingerprint::builder().fonts(["Arial"])),
        [Dimension::Fonts]
    );
    assert_eq!(
        on(Fingerprint::builder().media_device_counts(1, 1, 1)),
        [Dimension::MediaDevices]
    );
    assert_eq!(
        on(Fingerprint::builder().geolocation((1.0, 2.0))),
        [Dimension::Geolocation]
    );
    assert_eq!(
        on(Fingerprint::builder().webrtc(Spoof::Off)),
        [Dimension::WebRtc]
    );
    assert_eq!(
        on(Fingerprint::builder().battery(Spoof::Off)),
        [Dimension::Battery]
    );
    assert_eq!(
        on(Fingerprint::builder().connection(Spoof::Off)),
        [Dimension::Connection]
    );
    assert_eq!(
        on(Fingerprint::builder().storage_quota(300_000_000_000_u64)),
        [Dimension::Storage]
    );

    assert_eq!(
        on(Fingerprint::builder().speech_voices(Spoof::Off)),
        [Dimension::Speech]
    );
    assert_eq!(
        on(Fingerprint::builder().client_hints(Spoof::Off)),
        [Dimension::ClientHints]
    );
    assert_eq!(
        on(Fingerprint::builder().bluetooth(false)),
        [Dimension::Bluetooth]
    );
    assert_eq!(on(Fingerprint::builder().proxy(proxy)), [Dimension::Proxy]);
    assert_eq!(
        on(Fingerprint::builder().canvas_noise(CanvasNoise::Low)),
        [Dimension::Canvas]
    );
    assert_eq!(
        on(Fingerprint::builder().audio_noise(AudioNoise::Persistent)),
        [Dimension::Audio]
    );
    assert_eq!(
        on(Fingerprint::builder().blocked_ports(vec![9222])),
        [Dimension::Ports]
    );
    assert_eq!(
        on(Fingerprint::builder().block_trackers(true)),
        [Dimension::Trackers]
    );
    assert_eq!(
        on(Fingerprint::builder().webrtc_policy(WebRtcPolicy::PublicInterfaceOnly)),
        [Dimension::WebRtc]
    );
}

#[test]
fn presets_are_valid() {
    assert_eq!(Fingerprint::windows_desktop().os_type(), OsType::Windows);
    assert_eq!(Fingerprint::macos_desktop().os_type(), OsType::Macos);
    assert_eq!(Fingerprint::linux_desktop().os_type(), OsType::Linux);
    assert_eq!(Fingerprint::android_mobile().os_type(), OsType::Android);
    let ios = Fingerprint::ios_mobile_safari();
    assert_eq!(ios.os_type(), OsType::Ios);
    assert_eq!(ios.browser_type(), BrowserType::MobileSafari);
}

#[test]
fn proxy_url_includes_auth() {
    let proxy = ProxyConfig {
        r#type: "http".to_owned(),
        host: "proxy.example.com".to_owned(),
        port: 8080,
        username: Some("u".to_owned()),
        password: Some("p".to_owned()),
        save_traffic: false,
    };
    assert_eq!(proxy.to_url(), "http://u:p@proxy.example.com:8080");
}

fn every_preset() -> [(&'static str, Fingerprint); 6] {
    [
        ("windows", Fingerprint::windows_desktop()),
        ("edge", Fingerprint::edge_desktop()),
        ("macos", Fingerprint::macos_desktop()),
        ("linux", Fingerprint::linux_desktop()),
        ("android", Fingerprint::android_mobile()),
        ("ios", Fingerprint::ios_mobile_safari()),
    ]
}

#[test]
fn every_preset_validates_without_errors_or_warnings() {
    for (name, fp) in every_preset() {
        let report = fp.validate();
        assert!(report.errors.is_empty(), "{name}: {:?}", report.errors);
        assert!(report.warnings.is_empty(), "{name}: {:?}", report.warnings);
    }
}

#[test]
fn a_preset_is_the_same_every_time_so_its_noise_is_stable() {
    for (name, fp) in every_preset() {
        assert!(!fp.has_random_settings(), "{name}");
    }
    assert_eq!(
        Fingerprint::windows_desktop(),
        Fingerprint::windows_desktop()
    );
    assert_eq!(
        Fingerprint::windows_desktop().seed(),
        Fingerprint::windows_desktop().seed()
    );
    assert_ne!(
        Fingerprint::windows_desktop().seed(),
        Fingerprint::macos_desktop().seed()
    );
}

#[test]
fn every_preset_time_zone_is_one_the_table_of_places_knows_and_its_locale_agrees() {
    for (name, fp) in every_preset() {
        let zone = fp.timezone().as_str().expect("a time zone");
        assert!(
            randomize::locale_of_timezone(zone).is_some(),
            "{name}: {zone} is not in the table"
        );
        assert!(!fp.is_masked(Dimension::Geolocation), "{name}");
    }
}

#[test]
fn every_preset_masks_the_dimensions_its_values_and_its_policy_need() {
    for (name, fp) in every_preset() {
        for dimension in [
            Dimension::Navigator,
            Dimension::Localization,
            Dimension::Timezone,
            Dimension::Screen,
            Dimension::Graphics,
            Dimension::WebRtc,
            Dimension::Canvas,
            Dimension::Speech,
            Dimension::ChromeRuntime,
            Dimension::Headless,
            Dimension::NativeToString,
        ] {
            assert!(fp.is_masked(dimension), "{name}: {dimension:?} is off");
        }
    }
}

#[test]
fn safari_has_no_battery_connection_or_bluetooth_and_the_others_do() {
    let ios = Fingerprint::ios_mobile_safari();
    assert!(ios.battery().is_off() && ios.connection().is_off() && ios.bluetooth().is_off());
    let windows = Fingerprint::windows_desktop();
    assert!(windows.battery().is_value() && windows.connection().is_value());
    assert_eq!(windows.bluetooth().value(), Some(&false));
    assert_eq!(
        Fingerprint::android_mobile().bluetooth().value(),
        Some(&true)
    );
}

#[test]
fn the_chrome_presets_claim_one_current_major_in_the_frozen_format() {
    let version = format!("Chrome/{}.0.0.0", randomize::PRESET_CHROMIUM_MAJOR);
    for (fp, platform) in [
        (
            Fingerprint::windows_desktop(),
            "(Windows NT 10.0; Win64; x64)",
        ),
        (
            Fingerprint::macos_desktop(),
            "(Macintosh; Intel Mac OS X 10_15_7)",
        ),
        (Fingerprint::linux_desktop(), "(X11; Linux x86_64)"),
        (Fingerprint::android_mobile(), "(Linux; Android 10; K)"),
    ] {
        let ua = user_agent(&fp);
        assert!(ua.contains(&version), "{ua}");
        assert!(ua.contains(platform), "{ua}");
    }
    assert_eq!(
        user_agent(&Fingerprint::ios_mobile_safari()),
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
    );
}

#[test]
fn the_edge_preset_is_edge_and_not_chrome() {
    let fp = Fingerprint::edge_desktop();
    let major = randomize::PRESET_CHROMIUM_MAJOR;
    let ua = user_agent(&fp);
    assert!(ua.ends_with(&format!("Edg/{major}.0.0.0")), "{ua}");
    assert!(ua.contains(&format!("Chrome/{major}.0.0.0")), "{ua}");
    assert_eq!(fp.os_type(), OsType::Windows);
    assert_eq!(fp.platform().as_str(), Some("Win32"));
    assert_eq!(fp.webgl(), Fingerprint::windows_desktop().webgl());
}

#[test]
fn the_macro_names_each_preset() {
    assert_eq!(crate::fingerprint!(windows), Fingerprint::windows_desktop());
    assert_eq!(crate::fingerprint!(edge), Fingerprint::edge_desktop());
    assert_ne!(crate::fingerprint!(edge), crate::fingerprint!(windows));
    assert_eq!(crate::fingerprint!(macos), Fingerprint::macos_desktop());
    assert_eq!(crate::fingerprint!(linux), Fingerprint::linux_desktop());
    assert_eq!(crate::fingerprint!(android), Fingerprint::android_mobile());
    assert_eq!(crate::fingerprint!(ios), Fingerprint::ios_mobile_safari());
    assert_eq!(crate::fingerprint!(safari), crate::fingerprint!(ios));
    assert_eq!(
        crate::fingerprint!(safari_macos),
        Fingerprint::safari_macos()
    );
    assert_eq!(crate::fingerprint!(firefox), Fingerprint::firefox_desktop());
    assert_eq!(
        crate::fingerprint!(firefox_android),
        Fingerprint::firefox_android()
    );
    assert_eq!(crate::fingerprint!(brave), Fingerprint::brave_desktop());
    assert_eq!(crate::fingerprint!(opera), Fingerprint::opera_desktop());
    assert_eq!(crate::fingerprint!(vivaldi), Fingerprint::vivaldi_desktop());
}

#[test]
fn the_linux_preset_reports_a_linux_graphics_stack_and_the_mac_one_metal() {
    let linux = Fingerprint::linux_desktop();
    let gl = linux.webgl().value().expect("webgl");
    let renderer = gl.renderer.as_deref().unwrap_or_default();
    assert!(
        !renderer.contains("Direct3D") && !renderer.contains("D3D11"),
        "{renderer}"
    );
    assert!(renderer.contains("OpenGL"), "{renderer}");
    assert_eq!(
        gl.vendor.as_deref(),
        Some("Google Inc. (NVIDIA Corporation)")
    );

    let mac = Fingerprint::macos_desktop();
    let renderer = mac
        .webgl()
        .value()
        .and_then(|gl| gl.renderer.as_deref())
        .unwrap_or_default();
    assert!(renderer.contains("Metal"), "{renderer}");
}

#[test]
fn the_available_screen_is_what_was_given() {
    let fp = built(
        Fingerprint::builder()
            .screen(1920, 1080)
            .avail_screen((1920, 1040)),
    );
    assert_eq!(
        fp.avail_screen().value(),
        Some(&ScreenSize::new(1920, 1040))
    );
}

#[test]
fn the_locale_gives_the_language_list_and_the_user_agent_gives_the_os() {
    let from_locale = built(Fingerprint::builder().locale("de-DE"));
    assert_eq!(from_locale.languages().as_str(), Some("de-DE,de,en-US,en"));
    let given = built(Fingerprint::builder().locale("de-DE").languages("de-DE"));
    assert_eq!(given.languages().as_str(), Some("de-DE"));

    let mac = built(Fingerprint::builder().user_agent(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/155.0.0.0 Safari/537.36",
    ));
    assert_eq!(mac.os_type(), OsType::Macos);
    assert_eq!(mac.platform().as_str(), Some("MacIntel"));
    let explicit = built(
        Fingerprint::builder()
            .os_type(OsType::Linux)
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"),
    );
    assert_eq!(explicit.os_type(), OsType::Linux);
}

#[test]
fn mismatched_platform_and_ua_is_incoherent() {
    let fp = built(
        Fingerprint::builder()
            .os_type(OsType::Macos)
            .user_agent(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            )
            .platform("Win32"),
    );
    let report = fp.validate();
    assert!(!report.is_coherent());
    assert!(report.errors.iter().any(|e| e.contains("platform")));
}

#[test]
fn media_features_round_trip_through_the_builder_and_the_file() {
    let features = MediaFeatures {
        color_scheme: ColorScheme::Dark,
        reduced_motion: true,
        contrast: Contrast::More,
        ..MediaFeatures::new(ColorGamut::P3)
    };
    let fp = built(
        Fingerprint::builder()
            .os_type(OsType::Macos)
            .media_features(features),
    );

    assert_eq!(fp.media_features().value(), Some(&features));
    let text = serde_json::to_string(&fp).unwrap();
    assert!(text.contains(r#""color_gamut":"p3""#), "{text}");
    assert!(text.contains(r#""contrast":"more""#), "{text}");
    let again: Fingerprint = serde_json::from_str(&text).unwrap();
    assert_eq!(again, fp);
    assert!(
        Fingerprint::default().media_features().is_natural(),
        "the browser's own display and preferences by default"
    );
}

#[test]
fn media_features_have_no_off() {
    let error = Fingerprint::builder()
        .media_features(Spoof::Off)
        .build()
        .unwrap_err();

    assert_eq!(
        error,
        FingerprintError::OffNotAvailable {
            setting: "media_features"
        }
    );
}

#[test]
fn a_locale_fills_the_keyboard_layout() {
    let layout = |locale: &str| built(Fingerprint::builder().locale(locale));

    assert_eq!(
        layout("de-DE").keyboard_layout().value(),
        Some(&KeyboardLayout::Qwertz)
    );
    assert_eq!(
        layout("fr-FR").keyboard_layout().value(),
        Some(&KeyboardLayout::Azerty)
    );
    assert_eq!(
        layout("en-US").keyboard_layout().value(),
        Some(&KeyboardLayout::Qwerty)
    );
    assert!(
        layout("fr-CA").keyboard_layout().is_natural(),
        "Canada has no one layout, so none is claimed"
    );
    assert!(layout("ru-RU").keyboard_layout().is_natural());
    let none = built(Fingerprint::builder().os_type(OsType::Windows));
    assert!(none.keyboard_layout().is_natural());
    assert!(!none.is_masked(Dimension::Keyboard));
    assert!(layout("de-DE").is_masked(Dimension::Keyboard));
}

#[test]
fn a_given_layout_is_never_replaced() {
    let fp = built(
        Fingerprint::builder()
            .locale("de-DE")
            .keyboard_layout(KeyboardLayout::Azerty),
    );

    assert_eq!(fp.keyboard_layout().value(), Some(&KeyboardLayout::Azerty));
    assert!(
        fp.validate()
            .warnings
            .iter()
            .any(|w| w.contains("keyboard layout")),
        "{:?}",
        fp.validate().warnings
    );
    let text = serde_json::to_string(&fp).unwrap();
    assert!(text.contains(r#""keyboard_layout":"azerty""#), "{text}");
    let again: Fingerprint = serde_json::from_str(&text).unwrap();
    assert_eq!(again, fp);
}

#[test]
fn a_random_layout_follows_the_locale() {
    let german = built(
        Fingerprint::builder()
            .locale("de-DE")
            .keyboard_layout(Spoof::Random),
    );
    assert_eq!(
        german.keyboard_layout().value(),
        Some(&KeyboardLayout::Qwertz)
    );

    for seed in 0..40 {
        let fp = built(
            Fingerprint::builder()
                .seed(seed)
                .locale(Spoof::Random)
                .keyboard_layout(Spoof::Random),
        );
        let locale = fp.locale().as_str().expect("a drawn locale");
        assert_eq!(
            fp.keyboard_layout().value().copied(),
            KeyboardLayout::for_locale(locale),
            "seed {seed}, locale {locale}"
        );
    }
    let russian = built(
        Fingerprint::builder()
            .locale("ru-RU")
            .keyboard_layout(Spoof::Random),
    );
    assert!(
        russian.keyboard_layout().is_natural(),
        "a language with no one layout draws none"
    );
}

#[test]
fn the_keyboard_layout_has_no_off() {
    let error = Fingerprint::builder()
        .keyboard_layout(Spoof::Off)
        .build()
        .unwrap_err();

    assert_eq!(
        error,
        FingerprintError::OffNotAvailable {
            setting: "keyboard_layout"
        }
    );
}

#[test]

fn the_storage_quota_round_trips_through_the_builder_and_the_file() {
    let fp = built(Fingerprint::builder().storage_quota(300_000_000_000_u64));

    assert_eq!(fp.storage_quota().value(), Some(&300_000_000_000));
    let text = serde_json::to_string(&fp).unwrap();
    assert!(text.contains(r#""storage_quota":300000000000"#), "{text}");
    let again: Fingerprint = serde_json::from_str(&text).unwrap();
    assert_eq!(again, fp);
    assert!(
        Fingerprint::default().storage_quota().is_natural(),
        "the browser's own quota by default"
    );
    for preset in [
        Fingerprint::windows_desktop(),
        Fingerprint::android_mobile(),
        Fingerprint::ios_mobile_safari(),
    ] {
        assert!(preset.storage_quota().is_value());
        assert!(preset.is_masked(Dimension::Storage));
    }
}

#[test]
fn the_storage_quota_has_no_off() {
    let error = Fingerprint::builder()
        .storage_quota(Spoof::Off)
        .build()
        .unwrap_err();

    assert_eq!(
        error,
        FingerprintError::OffNotAvailable {
            setting: "storage_quota"
        }
    );
}

#[test]
fn a_random_quota_is_drawn_for_the_machine_and_follows_the_seed() {
    let drawn = |os: OsType, seed: u64| {
        built(
            Fingerprint::builder()
                .os_type(os)
                .seed(seed)
                .storage_quota(Spoof::Random),
        )
    };

    assert_eq!(
        drawn(OsType::Windows, 3).storage_quota(),
        drawn(OsType::Windows, 3).storage_quota()
    );
    assert!(drawn(OsType::Windows, 3).storage_quota().is_value());
    assert_ne!(
        drawn(OsType::Windows, 3).storage_quota(),
        drawn(OsType::Windows, 4).storage_quota()
    );
}

#[test]

fn the_default_battery_is_the_shape_chrome_gives_a_full_one() {
    let battery = BatteryProfile::default();

    assert!(battery.charging);
    assert!((battery.level - 1.0).abs() < f64::EPSILON, "{battery:?}");
    assert!(battery.charging_time.abs() < f64::EPSILON, "{battery:?}");
    assert!(battery.discharging_time.is_infinite(), "{battery:?}");
    for preset in [Fingerprint::windows_desktop(), Fingerprint::macos_desktop()] {
        assert_eq!(preset.battery().value(), Some(&battery));
    }
}

#[test]

fn a_wide_gamut_on_a_windows_persona_is_a_coherence_warning() {
    let wide = built(
        Fingerprint::builder()
            .os_type(OsType::Windows)
            .media_features(MediaFeatures::new(ColorGamut::P3)),
    );
    let narrow = built(
        Fingerprint::builder()
            .os_type(OsType::Windows)
            .media_features(MediaFeatures::new(ColorGamut::Srgb)),
    );
    let forced = built(
        Fingerprint::builder()
            .os_type(OsType::Macos)
            .media_features(MediaFeatures {
                forced_colors: true,
                ..MediaFeatures::new(ColorGamut::P3)
            }),
    );

    assert!(
        wide.validate().warnings.iter().any(|w| w.contains("gamut")),
        "{:?}",
        wide.validate().warnings
    );
    assert!(narrow.validate().warnings.is_empty());
    assert!(
        forced
            .validate()
            .warnings
            .iter()
            .any(|w| w.contains("forced-colors")),
        "{:?}",
        forced.validate().warnings
    );
}

#[test]

fn off_where_it_means_nothing_names_the_setting() {
    let refused = |builder: FingerprintBuilder| builder.build().unwrap_err();
    let off: [(&str, FingerprintBuilder); 12] = [
        ("user_agent", Fingerprint::builder().user_agent(Spoof::Off)),
        (
            "hardware_concurrency",
            Fingerprint::builder().hardware_concurrency(Spoof::Off),
        ),
        ("locale", Fingerprint::builder().locale(Spoof::Off)),
        ("timezone", Fingerprint::builder().timezone(Spoof::Off)),
        ("screen", Fingerprint::builder().screen_spoof(Spoof::Off)),
        (
            "pixel_ratio",
            Fingerprint::builder().pixel_ratio(Spoof::Off),
        ),
        ("webgl", Fingerprint::builder().webgl(Spoof::Off)),
        ("fonts", Fingerprint::builder().fonts(Spoof::Off)),
        ("proxy", Fingerprint::builder().proxy(Spoof::Off)),
        (
            "app_version",
            Fingerprint::builder().app_version(Spoof::Off),
        ),
        (
            "avail_screen",
            Fingerprint::builder().avail_screen(Spoof::Off),
        ),
        (
            "color_depth",
            Fingerprint::builder().color_depth(Spoof::Off),
        ),
    ];
    for (setting, builder) in off {
        assert_eq!(
            refused(builder),
            FingerprintError::OffNotAvailable { setting },
            "{setting}"
        );
    }
    let message = refused(Fingerprint::builder().timezone(Spoof::Off)).to_string();
    assert!(message.starts_with("timezone cannot be Off"), "{message}");
}

#[test]
fn off_is_a_state_of_the_eight_settings_that_can_be_turned_off() {
    let fp = built(
        Fingerprint::builder()
            .geolocation(Spoof::Off)
            .webrtc(Spoof::Off)
            .media_devices(Spoof::Off)
            .battery(Spoof::Off)
            .bluetooth(Spoof::Off)
            .speech_voices(Spoof::Off)
            .connection(Spoof::Off)
            .client_hints(Spoof::Off),
    );
    assert!(fp.geolocation().is_off() && fp.client_hints().is_off() && fp.battery().is_off());
    assert!(fp.webrtc().is_off() && fp.media_devices().is_off() && fp.bluetooth().is_off());
    assert!(fp.speech_voices().is_off() && fp.connection().is_off());
}

#[test]
fn a_proxy_without_a_host_is_refused_because_it_would_send_nothing_anywhere() {
    let error = Fingerprint::builder()
        .proxy(ProxyConfig::default())
        .build()
        .unwrap_err();
    assert!(
        matches!(
            error,
            FingerprintError::Incoherent {
                setting: "proxy",
                ..
            }
        ),
        "{error:?}"
    );
    let fine = built(Fingerprint::builder().proxy(ProxyConfig {
        host: "proxy.example".to_owned(),
        ..ProxyConfig::default()
    }));
    assert!(fine.is_masked(Dimension::Proxy));
}

#[test]
fn random_where_there_is_nothing_to_draw_names_the_setting() {
    for (setting, builder) in [
        ("proxy", Fingerprint::builder().proxy(Spoof::Random)),
        ("oscpu", Fingerprint::builder().oscpu(Spoof::Random)),
        ("build_id", Fingerprint::builder().build_id(Spoof::Random)),
    ] {
        assert_eq!(
            builder.build().unwrap_err(),
            FingerprintError::NoRandomValue { setting }
        );
    }
}

#[test]
fn a_built_fingerprint_holds_no_random() {
    let fp = built(
        Fingerprint::builder()
            .user_agent(Spoof::Random)
            .locale(Spoof::Random)
            .timezone(Spoof::Random)
            .geolocation(Spoof::Random)
            .screen_spoof(Spoof::Random)
            .webgl(Spoof::Random)
            .fonts(Spoof::Random)
            .media_devices(Spoof::Random)
            .webrtc(Spoof::Random)
            .battery(Spoof::Random)
            .client_hints(Spoof::Random),
    );
    assert!(!fp.has_random_settings());
    assert!(fp.user_agent().is_value() && fp.fonts().is_value() && fp.webrtc().is_value());
}

#[test]
fn the_same_seed_gives_the_same_fingerprint_and_another_gives_another() {
    let draw = |seed: u64| {
        built(
            Fingerprint::builder()
                .seed(seed)
                .user_agent(Spoof::Random)
                .timezone(Spoof::Random)
                .geolocation(Spoof::Random)
                .webgl(Spoof::Random),
        )
    };
    assert_eq!(draw(7), draw(7));
    assert_ne!(draw(7), draw(8));
    assert_eq!(draw(7).seed(), 7);
}

#[test]
fn without_a_seed_a_draw_uses_fresh_entropy_and_keeps_the_seed_it_used() {
    let draw = || {
        built(
            Fingerprint::builder()
                .user_agent(Spoof::Random)
                .geolocation(Spoof::Random),
        )
    };
    let (first, second) = (draw(), draw());
    assert_ne!(first.seed(), second.seed());
    let again = built(
        Fingerprint::builder()
            .seed(first.seed())
            .user_agent(Spoof::Random)
            .geolocation(Spoof::Random),
    );
    assert_eq!(again, first);
}

#[test]
fn a_random_place_agrees_with_a_given_time_zone() {
    for seed in 0..40 {
        let fp = built(
            Fingerprint::builder()
                .seed(seed)
                .timezone("Europe/Berlin")
                .locale(Spoof::Random)
                .languages(Spoof::Random)
                .geolocation(Spoof::Random),
        );
        assert_eq!(fp.locale().as_str(), Some("de-DE"), "seed {seed}");
        assert!(
            fp.languages()
                .as_str()
                .unwrap_or_default()
                .starts_with("de-DE"),
            "seed {seed}"
        );
        let place = fp.geolocation().value().expect("a position");
        assert!((place.latitude - 52.52).abs() < 0.1, "seed {seed}");
        assert!((place.longitude - 13.405).abs() < 0.1, "seed {seed}");
        let report = fp.validate();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }
}

#[test]
fn a_random_time_zone_agrees_with_a_given_locale() {
    let fp = built(
        Fingerprint::builder()
            .locale("ja-JP")
            .timezone(Spoof::Random)
            .geolocation(Spoof::Random),
    );
    assert_eq!(fp.timezone().as_str(), Some("Asia/Tokyo"));
    let place = fp.geolocation().value().expect("a position");
    assert!((place.latitude - 35.68).abs() < 0.2, "{place:?}");
}

#[test]
fn a_random_place_next_to_a_zone_the_table_lacks_is_an_error_that_says_why() {
    let error = Fingerprint::builder()
        .timezone("Pacific/Chatham")
        .locale(Spoof::Random)
        .build()
        .unwrap_err();
    match error {
        FingerprintError::Incoherent { setting, reason } => {
            assert_eq!(setting, "locale");
            assert!(reason.contains("Pacific/Chatham"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    let fine = built(
        Fingerprint::builder()
            .timezone("Pacific/Chatham")
            .screen_spoof(Spoof::Random)
            .webgl(Spoof::Random),
    );
    assert!(fine.screen().is_value() && fine.webgl().is_value());
}

#[test]
fn a_random_machine_is_one_the_operating_system_reports() {
    for (os, needle) in [
        (OsType::Windows, "Direct3D"),
        (OsType::Macos, "Metal"),
        (OsType::Linux, "OpenGL"),
    ] {
        for seed in 0..25 {
            let fp = built(
                Fingerprint::builder()
                    .os_type(os)
                    .seed(seed)
                    .webgl(Spoof::Random)
                    .platform(Spoof::Random),
            );
            let renderer = fp
                .webgl()
                .value()
                .and_then(|gl| gl.renderer.as_deref())
                .unwrap_or_default();
            assert!(renderer.contains(needle), "{os:?} {renderer}");
            assert_eq!(fp.platform().as_str(), Some(os.platform()));
        }
    }
}

#[test]
fn the_operating_system_of_a_given_user_agent_decides_what_is_drawn() {
    let fp = built(
        Fingerprint::builder()
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/150.0.0.0 Safari/537.36")
            .webgl(Spoof::Random)
            .client_hints(Spoof::Random),
    );
    assert_eq!(fp.os_type(), OsType::Macos);
    let renderer = fp
        .webgl()
        .value()
        .and_then(|g| g.renderer.as_deref())
        .unwrap_or_default();
    assert!(renderer.contains("Metal"), "{renderer}");
    let hints = fp.client_hints().value().expect("hints");
    assert!(hints.brands.iter().any(|b| b.version == "150"), "{hints:?}");
}

#[test]
fn a_pinned_major_reaches_the_random_user_agent_and_client_hints() {
    let fp = built(
        Fingerprint::builder()
            .os_type(OsType::Windows)
            .core_version(150)
            .user_agent(Spoof::Random)
            .client_hints(Spoof::Random),
    );
    assert!(
        user_agent(&fp).contains("Chrome/150.0.0.0"),
        "{}",
        user_agent(&fp)
    );
    let hints = fp.client_hints().value().expect("hints");
    assert!(hints.brands.iter().any(|b| b.version == "150"), "{hints:?}");
    assert_eq!(fp.core_version(), Some(150));
}

#[test]
fn a_safari_draw_has_no_client_hints_battery_connection_or_bluetooth() {
    let fp = Fingerprint::randomized(OsType::Ios, 3);
    assert_eq!(fp.browser_type(), BrowserType::MobileSafari);
    assert!(fp.client_hints().is_off());
    assert!(fp.battery().is_off() && fp.connection().is_off() && fp.bluetooth().is_off());
    assert!(fp.device_memory().is_natural());
}

#[test]
fn randomized_with_major_claims_that_major_and_keeps_the_rest_of_the_seed() {
    let free = Fingerprint::randomized(OsType::Macos, 12);
    let pinned = Fingerprint::randomized_with_major(OsType::Macos, 12, 155);
    assert_eq!(pinned.core_version(), Some(155));
    assert!(user_agent(&pinned).contains("Chrome/155.0.0.0"));
    assert_eq!(pinned.timezone(), free.timezone());
    assert_eq!(pinned.webgl(), free.webgl());
    assert_eq!(pinned.seed(), free.seed());
    assert!(pinned.validate().is_coherent());
}

#[test]
fn every_randomized_persona_validates_without_a_warning() {
    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
        OsType::Ios,
    ] {
        for seed in (0..40).chain([u64::MAX]) {
            let report = Fingerprint::randomized(os, seed).validate();
            assert!(
                report.errors.is_empty(),
                "{os:?} {seed}: {:?}",
                report.errors
            );
            assert!(
                report.warnings.is_empty(),
                "{os:?} {seed}: {:?}",
                report.warnings
            );
        }
    }
}

#[test]
fn the_policy_and_its_shortcuts_come_in_any_order() {
    let policy_first = built(
        Fingerprint::builder()
            .policy(StealthPolicy::balanced())
            .canvas_noise(CanvasNoise::Random)
            .grant_permissions(true),
    );
    let shortcuts_first = built(
        Fingerprint::builder()
            .canvas_noise(CanvasNoise::Random)
            .grant_permissions(true)
            .policy(StealthPolicy::balanced()),
    );
    assert_eq!(policy_first, shortcuts_first);
    assert_eq!(policy_first.policy().canvas_noise, CanvasNoise::Random);
    assert!(policy_first.policy().grant_permissions && policy_first.policy().chrome_runtime);
}

#[test]
fn change_policy_changes_run_in_order_after_the_base() {
    let fp = built(
        Fingerprint::builder()
            .change_policy(|p| p.grant_permissions(true))
            .change_policy(|p| p.grant_permissions(false).disable_csp(true))
            .policy(StealthPolicy::max()),
    );
    assert!(!fp.policy().grant_permissions);
    assert!(fp.policy().disable_csp && fp.policy().block_trackers);
}

#[test]
fn a_policy_never_changes_a_setting() {
    let plain = built(Fingerprint::builder().timezone("Europe/Berlin"));
    for policy in [
        StealthPolicy::default(),
        StealthPolicy::balanced(),
        StealthPolicy::native_only(),
        StealthPolicy::max(),
    ] {
        let with = built(
            Fingerprint::builder()
                .timezone("Europe/Berlin")
                .policy(policy),
        );
        assert_eq!(with.timezone(), plain.timezone());
        assert!(with.screen().is_natural() && with.webrtc().is_natural());
        assert!(with.user_agent().is_natural() && with.battery().is_natural());
    }
}

#[test]
fn a_tracker_list_is_a_request_to_block_and_can_be_refused_by_a_later_change() {
    let fp = built(Fingerprint::builder().blocked_trackers(vec!["metrics.test".to_owned()]));
    assert!(fp.is_masked(Dimension::Trackers));
    assert_eq!(fp.tracker_hosts(), vec!["metrics.test"]);

    let refused = built(
        Fingerprint::builder()
            .blocked_trackers(vec!["metrics.test".to_owned()])
            .block_trackers(false),
    );
    assert!(!refused.is_masked(Dimension::Trackers));
    assert!(!refused.tracker_hosts().is_empty(), "the default list");
}

#[test]
fn tracker_hosts_fall_back_to_defaults() {
    assert!(!Fingerprint::windows_desktop().tracker_hosts().is_empty());
}

#[test]
fn to_builder_changes_one_setting_and_keeps_the_rest() {
    let fp = Fingerprint::windows_desktop();
    let changed = built(fp.to_builder().timezone("Asia/Tokyo"));

    assert_eq!(changed.timezone().as_str(), Some("Asia/Tokyo"));
    assert_eq!(changed.screen(), fp.screen());
    assert_eq!(changed.webgl(), fp.webgl());
    assert_eq!(changed.policy(), fp.policy());
    assert_eq!(changed.seed(), fp.seed());
    assert_eq!(built(fp.to_builder()), fp);
}

#[test]
fn to_builder_keeps_the_os_even_when_the_user_agent_is_changed() {
    let fp = Fingerprint::linux_desktop();
    let changed = built(fp.to_builder().user_agent("Mozilla/5.0 (Windows NT 10.0)"));
    assert_eq!(changed.os_type(), OsType::Linux);
}

#[test]
fn json_leaves_natural_settings_out() {
    let fp = built(
        Fingerprint::builder()
            .timezone("Europe/Berlin")
            .webrtc(Spoof::Off),
    );
    let json = serde_json::to_value(&fp).unwrap();
    let object = json.as_object().unwrap();

    assert_eq!(object["timezone"], "Europe/Berlin");
    assert_eq!(object["webrtc"], "off");
    assert!(!object.contains_key("screen") && !object.contains_key("user_agent"));
}

#[test]
fn json_round_trips_every_preset_and_a_drawn_persona() {
    for (name, fp) in every_preset() {
        let text = serde_json::to_string(&fp).unwrap();
        let again: Fingerprint = serde_json::from_str(&text).unwrap();
        assert_eq!(again, fp, "{name}");
    }
    let drawn = Fingerprint::randomized(OsType::Windows, 9);
    let again: Fingerprint = serde_json::from_str(&serde_json::to_string(&drawn).unwrap()).unwrap();
    assert_eq!(again, drawn);
}

#[test]
fn json_round_trips_a_fingerprint_with_every_setting_given() {
    let everything = built(
        Fingerprint::builder()
            .os_type(OsType::Linux)
            .seed(5)
            .user_agent("Mozilla/5.0 (X11; Linux x86_64)")
            .platform("Linux x86_64")
            .hardware_concurrency(4)
            .device_memory(8.0)
            .max_touch_points(0)
            .vendor("Google Inc.")
            .oscpu("Linux x86_64")
            .product_sub("20030107")
            .build_id("20100101")
            .app_version("5.0 (X11)")
            .locale("de-DE")
            .languages("de-DE,de")
            .accept_languages("de-DE,de;q=0.9")
            .timezone("Europe/Berlin")
            .screen(1280, 720)
            .avail_screen((1280, 680))
            .pixel_ratio(1.5)
            .color_depth(24)
            .webgl(WebGl::new("V", "R").ids("0x1", "0x2"))
            .media_devices(MediaDevices::counts(1, 1, 1))
            .geolocation(Geolocation::new(1.0, 2.0).altitude(3.0).accuracy(4.0))
            .fonts(["Arial"])
            .proxy(ProxyConfig {
                r#type: "http".to_owned(),
                host: "proxy.example".to_owned(),
                port: 8080,
                ..ProxyConfig::default()
            })
            .webrtc(("203.0.113.9", "10.0.0.2"))
            .battery(BatteryProfile::default())
            .connection(ConnectionProfile::default())
            .speech_voices(SpeechVoice::default_set())
            .bluetooth(true)
            .client_hints(ClientHints::default())
            .local_storage(true)
            .save_service_worker(true)
            .custom_start_urls(vec!["https://example.com".to_owned()])
            .policy(StealthPolicy::max()),
    );
    let text = serde_json::to_string(&everything).unwrap();
    let again: Fingerprint = serde_json::from_str(&text).unwrap();
    assert_eq!(again, everything);
}

#[test]
fn a_battery_that_never_empties_survives_json() {
    let fp = built(Fingerprint::builder().battery(BatteryProfile::default()));
    let text = serde_json::to_string(&fp).unwrap();
    assert!(text.contains(r#""discharging_time":null"#), "{text}");
    let again: Fingerprint = serde_json::from_str(&text).unwrap();
    assert_eq!(
        again.battery().value().map(|b| b.discharging_time),
        Some(f64::INFINITY)
    );
}

#[test]
fn json_reads_a_keyword_in_place_of_a_value_and_resolves_random() {
    let text = r#"{
        "timezone": "Europe/Berlin",
        "geolocation": "random",
        "webrtc": "off",
        "screen": {"width": 800, "height": 600},
        "seed": 11
    }"#;
    let fp: Fingerprint = serde_json::from_str(text).unwrap();

    assert!(
        fp.geolocation().is_value(),
        "random is drawn when it is read"
    );
    assert!(fp.webrtc().is_off());
    assert_eq!(fp.screen().value().map(|s| s.height), Some(600));
    assert_eq!(fp.seed(), 11);
    let place = fp.geolocation().value().unwrap();
    assert!((place.latitude - 52.52).abs() < 0.1);
    // The same text gives the same fingerprint, because the seed is in it.
    assert_eq!(serde_json::from_str::<Fingerprint>(text).unwrap(), fp);
}

#[test]
fn json_in_the_old_flat_shape_is_an_error_and_not_a_silent_loss() {
    let old = r#"{ "os_type": "Windows", "hardware_concurrency": 8,
        "screen_width": 1920, "flags": { "navigator_masking": "Custom" } }"#;
    let error = serde_json::from_str::<Fingerprint>(old)
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown field"), "{error}");
}

#[test]
fn json_with_an_off_where_it_means_nothing_is_an_error() {
    let error = serde_json::from_str::<Fingerprint>(r#"{ "timezone": "off" }"#)
        .unwrap_err()
        .to_string();
    assert!(error.contains("timezone cannot be Off"), "{error}");
}

#[test]
fn client_hints_saved_before_wow64_and_form_factors_still_load() {
    let raw = r#"{
        "brands": [], "full_version_list": [], "platform": "macOS",
        "platform_version": "15.0.0", "architecture": "arm", "bitness": "64",
        "model": "", "ua_full_version": "155.0.0.0", "mobile": false
    }"#;
    let hints: ClientHints = serde_json::from_str(raw).unwrap();
    assert!(!hints.wow64);
    assert!(hints.form_factors.is_empty());
    assert_eq!(hints.platform, "macOS");
}

#[test]
fn client_hints_carry_wow64_and_form_factors_through_serde() {
    let hints = ClientHints {
        wow64: true,
        form_factors: vec!["Desktop".to_owned()],
        ..ClientHints::default()
    };
    let again: ClientHints = serde_json::from_str(&serde_json::to_string(&hints).unwrap()).unwrap();
    assert_eq!(again, hints);
}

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
    use super::super::mimic::{Build, Machine, Place, Rendering, Specimen};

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
    use super::super::mimic::{Build, Machine, Place};

    let place = Place::named("de-de-berlin").unwrap();
    let machine = Machine::named("macbook-13-m1").unwrap();
    let build = Build::named("chrome-159-macos").unwrap();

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
