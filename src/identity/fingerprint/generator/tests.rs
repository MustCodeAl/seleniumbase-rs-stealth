use super::super::profile::ScreenOrientationType;
use super::super::randomize::{edge_hints, known_full_version};
use super::*;

#[test]
fn profile_fingerprint_deserializes_from_unified_keywords() {
    let json_data = r#"{
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/157.0.0.0",
        "platform": "Win32",
        "languages": ["en-US", "en"],
        "hardware_concurrency": 16,
        "device_memory": 16.0,
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": "ANGLE (NVIDIA RTX 4070)",
        "canvas_noise": "random",
        "audio_noise": "persistent",
        "webrtc_policy": "disable_non_proxied_udp",
        "color_gamut": "srgb",
        "hdr": false,
        "audio_sample_rate": 48000,
        "fonts": ["Arial", "Segoe UI"],
        "screen_width": 2560,
        "screen_height": 1440,
        "device_pixel_ratio": 1.0,
        "timezone": "America/Chicago"
    }"#;

    let profile: ProfileFingerprint = serde_json::from_str(json_data).expect("valid profile");
    assert_eq!(
        profile.user_agent.as_deref(),
        Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/157.0.0.0")
    );
    assert_eq!(profile.languages, vec!["en-US", "en"]);
    assert_eq!(profile.hardware_concurrency, Some(16));
    assert_eq!(profile.device_memory, Some(16.0));
    assert_eq!(
        profile.webgl_vendor.as_deref(),
        Some("Google Inc. (NVIDIA)")
    );
    assert_eq!(
        profile.webgl_renderer.as_deref(),
        Some("ANGLE (NVIDIA RTX 4070)")
    );
    assert_eq!(profile.canvas_noise, Some(CanvasNoise::Random));
    assert_eq!(profile.audio_noise, Some(AudioNoise::Persistent));
    assert_eq!(
        profile.webrtc_policy,
        Some(WebRtcPolicy::DisableNonProxiedUdp)
    );
    assert_eq!(profile.color_gamut, Some(ColorGamut::Srgb));
    assert_eq!(profile.audio_sample_rate, Some(48000));
    assert_eq!(profile.screen_width, Some(2560));
    assert_eq!(profile.screen_height, Some(1440));
}

#[test]
fn profile_fingerprint_deserializes_from_fingerprint_api_names() {
    let json_data = r#"{
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        "webgl_vendor": "Apple",
        "webgl_renderer": "Apple M1",
        "audio_noise": "persistent",
        "webrtc_policy": "disable_non_proxied_udp",
        "canvas_noise": "persistent",
        "languages": ["de-DE", "de"]
    }"#;

    let profile: ProfileFingerprint = serde_json::from_str(json_data).expect("valid profile");
    assert_eq!(
        profile.user_agent.as_deref(),
        Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
    );
    assert_eq!(profile.webgl_vendor.as_deref(), Some("Apple"));
    assert_eq!(profile.webgl_renderer.as_deref(), Some("Apple M1"));
    assert_eq!(profile.audio_noise, Some(AudioNoise::Persistent));
    assert_eq!(
        profile.webrtc_policy,
        Some(WebRtcPolicy::DisableNonProxiedUdp)
    );
    assert_eq!(profile.canvas_noise, Some(CanvasNoise::Persistent));
    assert_eq!(profile.languages, vec!["de-DE", "de"]);
}

#[test]
fn generator_uses_correlated_core_fingerprint_fields_without_hardcoded_gpu_or_display() {
    let mut windows_renderers = std::collections::HashSet::new();
    let mut mac_renderers = std::collections::HashSet::new();
    for seed in 1..20 {
        let win_bundle = FingerprintGenerator::new(seed)
            .os(OsType::Windows)
            .major(157)
            .generate();
        assert_eq!(win_bundle.profile.os, Some(OsType::Windows));
        assert_eq!(
            win_bundle.profile.webgl_renderer.as_deref(),
            win_bundle.fingerprint.webgl_renderer()
        );
        assert_eq!(
            win_bundle.gpu.renderer,
            win_bundle
                .fingerprint
                .webgl_renderer()
                .expect("fingerprint sets WebGL renderer")
        );
        assert_eq!(
            win_bundle.profile.hardware_concurrency,
            win_bundle
                .fingerprint
                .hardware_concurrency()
                .value()
                .copied()
        );
        assert_eq!(
            win_bundle.profile.device_memory,
            win_bundle.fingerprint.device_memory().value().copied()
        );
        assert_eq!(
            win_bundle.profile.timezone.as_deref(),
            win_bundle.fingerprint.timezone().as_str()
        );
        let screen = win_bundle
            .fingerprint
            .screen()
            .value()
            .expect("expected string value");
        let avail = win_bundle
            .fingerprint
            .avail_screen()
            .value()
            .expect("fingerprint sets available screen");
        assert_eq!(win_bundle.display.width, screen.width);
        assert_eq!(win_bundle.display.height, screen.height);
        assert_eq!(win_bundle.display.avail_width, avail.width);
        assert_eq!(win_bundle.display.avail_height, avail.height);
        assert!(
            win_bundle
                .profile
                .languages
                .iter()
                .all(|l| !l.contains(";q="))
        );
        assert!(win_bundle.fingerprint.validate().is_coherent());
        windows_renderers.insert(win_bundle.gpu.renderer);

        let mac_bundle = FingerprintGenerator::new(seed)
            .os(OsType::Macos)
            .major(156)
            .generate();
        assert_eq!(mac_bundle.profile.os, Some(OsType::Macos));
        assert_eq!(mac_bundle.display.color_gamut, ColorGamut::P3);
        assert_eq!(mac_bundle.webgpu.vendor, "apple");
        assert_eq!(mac_bundle.webgpu.architecture, "metal-3");
        assert_eq!(
            mac_bundle.gpu.renderer,
            mac_bundle
                .fingerprint
                .webgl_renderer()
                .expect("fingerprint sets WebGL renderer")
        );
        assert!(mac_bundle.fonts.contains(&"Helvetica Neue".to_string()));
        mac_renderers.insert(mac_bundle.gpu.renderer);
    }
    assert!(windows_renderers.len() > 1, "GPU must vary by seed");
    assert!(mac_renderers.len() > 1, "Mac GPU must vary by seed");
}

#[test]
fn generator_creates_genuine_grease_and_known_chromium_builds() {
    for (major, expected_full, expected_grease) in [
        (155, "155.0.8059.40", "Not(A:Brand"),
        (156, "156.0.8078.35", "Not:A-Brand"),
        (157, "157.0.8103.39", "Not-A.Brand"),
        (158, "158.0.8127.110", "Not.A/Brand"),
        (159, "159.0.8154.59", "Not/A)Brand"),
    ] {
        let bundle = FingerprintGenerator::new(101)
            .os(OsType::Windows)
            .major(major)
            .generate();
        assert_eq!(
            known_full_version(major).map(|k| k.full_version),
            Some(expected_full)
        );
        assert_eq!(bundle.client_hints.ua_full_version, expected_full);
        assert!(
            bundle
                .client_hints
                .brands
                .iter()
                .any(|b| b.brand == expected_grease),
            "expected GREASE brand {expected_grease} in {:?}",
            bundle.client_hints.brands
        );
        assert!(
            bundle
                .client_hints
                .full_version_list
                .iter()
                .any(|b| b.brand == "Google Chrome" && b.version == expected_full)
        );
        let sec_ch_ua = bundle.headers.get("Sec-CH-UA").expect("Sec-CH-UA");
        assert!(sec_ch_ua.contains(expected_grease), "{sec_ch_ua}");
        let full_list = bundle
            .headers
            .get("Sec-CH-UA-Full-Version-List")
            .expect("Sec-CH-UA-Full-Version-List");
        assert!(full_list.contains(expected_full), "{full_list}");
        assert!(
            !full_list.contains("7163"),
            "no fake 7163 build: {full_list}"
        );
    }

    let edge = edge_hints(157);
    assert!(edge.brands.iter().any(|b| b.brand == "Microsoft Edge"));
    assert!(!edge.brands.iter().any(|b| b.brand == "Google Chrome"));
}

#[test]
fn from_fingerprint_reads_actual_client_hints_version_avail_screen_and_media_features() {
    let fp = Fingerprint::builder()
        .os_type(OsType::Macos)
        .core_version(155)
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36")
        .screen(1512, 982)
        .avail_screen((1512, 940))
        .audio_sample_rate(44100)
        .media_features(MediaFeatures {
            color_gamut: ColorGamut::P3,
            dynamic_range: DynamicRange::High,
            ..MediaFeatures::new(ColorGamut::P3)
        })
        .build()
        .expect("valid fingerprint");

    let profile = ProfileFingerprint::from_fingerprint(&fp);
    assert_eq!(profile.avail_width, Some(1512));
    assert_eq!(profile.avail_height, Some(940));
    assert_eq!(profile.color_gamut, Some(ColorGamut::P3));
    assert_eq!(profile.hdr, Some(true));
    assert_eq!(profile.audio_sample_rate, Some(44100));
    let ch = profile
        .client_hints
        .as_ref()
        .expect("Chromium client hints");
    assert_eq!(ch.ua_full_version, "155.0.8059.40");
    assert!(ch.brands.iter().any(|b| b.brand == "Not(A:Brand"));

    let ios_fp = Fingerprint::randomized(OsType::Ios, 7);
    let ios_profile = ProfileFingerprint::from_fingerprint(&ios_fp);
    assert_eq!(ios_profile.browser, Some(BrowserType::MobileSafari));
    assert!(ios_profile.client_hints.is_none());
    assert!(ios_profile.battery.is_none());
    assert!(ios_profile.network.is_none());
    assert!(ios_profile.device_memory.is_none());
}

#[test]
fn generator_creates_webgl_parameters_and_webgpu_limits() {
    let generator = FingerprintGenerator::new(101)
        .os(OsType::Windows)
        .major(157);
    let bundle = generator.generate();

    assert_eq!(bundle.gpu.parameters.max_texture_size, 16384);
    assert_eq!(bundle.gpu.parameters.max_viewport_dims, [16384, 16384]);
    assert_eq!(bundle.gpu.parameters.max_array_texture_layers, 2048);
    assert_eq!(bundle.gpu.parameters.max_uniform_block_size, 65536);
    assert_eq!(bundle.gpu.parameters.max_uniform_buffer_bindings, 84);
    assert_eq!(bundle.webgpu.limits.max_texture_dimension_2d, 16384);
    assert_eq!(
        bundle.display.avail_height,
        bundle.display.height.saturating_sub(40)
    );
    assert_eq!(
        bundle.display.orientation.orientation_type,
        ScreenOrientationType::LandscapePrimary
    );
    assert_eq!(bundle.media_devices.devices.len(), 3);
    assert_eq!(bundle.client_hints.platform, "Windows");
    assert_ne!(bundle.webgpu.vendor, "");

    let android = FingerprintGenerator::new(77)
        .os(OsType::Android)
        .major(157)
        .generate();
    assert!(
        !android
            .gpu
            .extensions
            .iter()
            .any(|e| e.contains("s3tc") || e.contains("bptc") || e.contains("rgtc"))
    );
    assert!(android.client_hints.mobile);
    assert_eq!(android.display.avail_height, android.display.height);

    let linux = FingerprintGenerator::new(55)
        .os(OsType::Linux)
        .major(157)
        .generate();
    assert_eq!(linux.audio.sample_rate, 44100);
    assert!(linux.fingerprint.validate().is_coherent());
}

#[test]
fn profile_to_fingerprint_roundtrip_preserves_metadata() {
    let generated = FingerprintGenerator::new(33)
        .os(OsType::Macos)
        .major(155)
        .hdr(true)
        .audio_sample_rate(48000)
        .generate();
    let rebuilt = generated
        .profile
        .to_fingerprint()
        .expect("roundtrip fingerprint builds");
    assert!(rebuilt.validate().is_coherent());
    assert_eq!(rebuilt.seed(), generated.fingerprint.seed());
    assert_eq!(rebuilt.audio_sample_rate(), Some(48000));
    assert_eq!(
        rebuilt.avail_screen().value(),
        generated.fingerprint.avail_screen().value()
    );
    assert_eq!(
        rebuilt.media_features().value().map(|m| m.dynamic_range),
        Some(DynamicRange::High)
    );
    assert_eq!(
        rebuilt
            .client_hints()
            .value()
            .map(|c| c.ua_full_version.as_str()),
        Some("155.0.8059.40")
    );
}

#[test]
fn profile_fingerprint_roundtrips_gpc_storage_quota_and_speech_voices() {
    use crate::identity::fingerprint::{ColorScheme, ReducedMotion, SpeechVoice};

    let voices = vec![SpeechVoice {
        name: "Custom Voice".to_owned(),
        lang: "en-US".to_owned(),
        default: true,
        local_service: true,
        voice_uri: "custom-voice".to_owned(),
    }];
    let fp = Fingerprint::builder()
        .os_type(OsType::Macos)
        .max_touch_points(10)
        .client_hints(Spoof::Off)
        .media_features(MediaFeatures {
            color_scheme: ColorScheme::Dark,
            reduced_motion: true,
            ..MediaFeatures::new(ColorGamut::P3)
        })
        .global_privacy_control(true)
        .storage_quota(128_u64 * 1_073_741_824)
        .speech_voices(voices.clone())
        .build()
        .expect("fingerprint builds");

    let profile = ProfileFingerprint::from_fingerprint(&fp);
    assert_eq!(profile.max_touch_points, Some(10));
    assert!(profile.client_hints_disabled);
    assert!(profile.client_hints.is_none());
    assert_eq!(profile.color_scheme, Some(ColorScheme::Dark));
    assert_eq!(profile.reduced_motion, Some(ReducedMotion::Reduce));
    assert_eq!(profile.global_privacy_control, Some(true));
    assert_eq!(profile.storage_quota_gb, Some(128));
    assert_eq!(profile.speech_voices, voices);

    let roundtripped = profile
        .to_fingerprint()
        .expect("profile roundtrips back to fingerprint");
    assert_eq!(roundtripped.max_touch_points().value(), Some(&10));
    assert!(roundtripped.client_hints().is_off());
    assert_eq!(
        roundtripped
            .media_features()
            .value()
            .map(|m| m.color_scheme),
        Some(ColorScheme::Dark)
    );
    assert_eq!(
        roundtripped
            .media_features()
            .value()
            .map(|m| m.reduced_motion),
        Some(true)
    );
    assert_eq!(roundtripped.global_privacy_control().value(), Some(&true));
    assert_eq!(
        roundtripped.storage_quota().value(),
        Some(&(128_u64 * 1_073_741_824))
    );
    assert_eq!(roundtripped.speech_voices().value(), Some(&voices));

    // Explicit ProfileFingerprint fields also survive to_fingerprint when color_gamut/hdr are None.
    let direct = ProfileFingerprint {
        os: Some(OsType::Windows),
        browser: Some(BrowserType::Chromium),
        max_touch_points: Some(5),
        client_hints_disabled: true,
        color_scheme: Some(ColorScheme::Dark),
        reduced_motion: Some(ReducedMotion::Reduce),
        global_privacy_control: Some(false),
        storage_quota_gb: Some(64),
        speech_voices: voices.clone(),
        ..ProfileFingerprint::default()
    };
    let built = direct
        .to_fingerprint()
        .expect("direct profile builds fingerprint");
    assert_eq!(built.max_touch_points().value(), Some(&5));
    assert!(built.client_hints().is_off());
    assert_eq!(
        built.media_features().value().map(|m| m.color_scheme),
        Some(ColorScheme::Dark)
    );
    assert_eq!(
        built.media_features().value().map(|m| m.reduced_motion),
        Some(true)
    );
    assert_eq!(built.global_privacy_control().value(), Some(&false));
    assert_eq!(
        built.storage_quota().value(),
        Some(&(64_u64 * 1_073_741_824))
    );
    assert_eq!(built.speech_voices().value(), Some(&voices));
}

#[test]
fn fingerprint_options_builder_validates_constraints_and_is_deterministic() {
    let invalid_ver = FingerprintOptions::builder()
        .min_version(157)
        .max_version(154)
        .build();
    assert!(invalid_ver.is_err());

    let invalid_screen = FingerprintOptions::builder()
        .screen(ScreenConstraints::new().min_width(1920).max_width(1280))
        .build();
    assert!(invalid_screen.is_err());

    let opts = FingerprintOptions::builder()
        .os(OsType::Macos)
        .browser(BrowserType::Chromium)
        .min_version(154)
        .max_version(156)
        .locales(vec!["en-GB".to_owned(), "en".to_owned()])
        .timezone("Europe/London")
        .screen(
            ScreenConstraints::new()
                .min_width(1280)
                .max_width(1440)
                .device_pixel_ratio(2.0)
                .hdr_mode(HdrMode::High)
                .color_depth(30),
        )
        .webgl_override("CustomVendor", "CustomRenderer")
        .webgpu_enabled(false)
        .hardware_concurrency(12)
        .device_memory(16)
        .canvas_noise_amplitude(0.02)
        .audio_noise_amplitude(0.001)
        .audio_sample_rate(48000)
        .dom_rect_jitter(0.0005)
        .font_metrics_jitter(0.0002)
        .webrtc_policy(WebRtcPolicy::DisableNonProxiedUdp)
        .connection(ConnectionOverride::new("4g", 50, 10.0).save_data(true))
        .media_devices(1, 2, 1)
        .seed(4242)
        .build()
        .expect("valid options");

    let first = FingerprintGenerator::generate_with(&opts);
    let second = FingerprintGenerator::generate_with(&opts);
    assert_eq!(first.profile, second.profile);
    assert_eq!(first.profile.timezone.as_deref(), Some("Europe/London"));
    assert_eq!(first.profile.webgl_vendor.as_deref(), Some("CustomVendor"));
    assert_eq!(
        first.profile.webgl_renderer.as_deref(),
        Some("CustomRenderer")
    );
    assert_eq!(first.profile.hardware_concurrency, Some(12));
    assert_eq!(first.profile.device_memory, Some(16.0));
    assert!(!first.profile.webgpu_enabled);
    assert_eq!(first.profile.canvas_noise_amplitude, Some(0.02));
    assert_eq!(first.media_devices.devices.len(), 4);
}

#[test]
fn cross_layer_identity_fixes_cover_mobile_media_features_dnt_gpc_and_non_chromium_profiles() {
    use super::super::bayesian::{FingerprintConverter, HeaderGenerator, RequestContext};
    use super::super::settings::{HoverType, PointerType};

    // Mobile personas report pointer: coarse and hover: none while desktops report fine / hover.
    for os in [OsType::Android, OsType::Ios] {
        let mf = MediaFeatures::for_os(os);
        assert_eq!(mf.pointer, PointerType::Coarse, "{os:?}");
        assert_eq!(mf.hover, HoverType::None, "{os:?}");
        let drawn = Fingerprint::randomized(os, 13);
        let drawn_mf = drawn
            .media_features()
            .value()
            .expect("mobile media features");
        assert_eq!(drawn_mf.pointer, PointerType::Coarse, "{os:?}");
        assert_eq!(drawn_mf.hover, HoverType::None, "{os:?}");
        let generated = FingerprintGenerator::new(13).os(os).generate();
        let gen_mf = generated
            .fingerprint
            .media_features()
            .value()
            .expect("generated mobile media features");
        assert_eq!(gen_mf.pointer, PointerType::Coarse, "{os:?}");
        assert_eq!(gen_mf.hover, HoverType::None, "{os:?}");
    }
    for os in [OsType::Windows, OsType::Macos, OsType::Linux] {
        let mf = MediaFeatures::for_os(os);
        assert_eq!(mf.pointer, PointerType::Fine, "{os:?}");
        assert_eq!(mf.hover, HoverType::Hover, "{os:?}");
    }

    // Validator warns when mobile has fine/hover or when iOS carries Client Hints.
    let bad_mobile = Fingerprint::android_mobile()
        .to_builder()
        .media_features(MediaFeatures::new(ColorGamut::Srgb))
        .build()
        .expect("mobile with desktop media features builds");
    let mobile_report = bad_mobile.validate();
    assert!(
        mobile_report
            .warnings
            .iter()
            .any(|w| w.contains("pointer 'fine'"))
    );
    assert!(
        mobile_report
            .warnings
            .iter()
            .any(|w| w.contains("hover 'hover'"))
    );

    // Firefox Android draws Linux aarch64 platform matching oscpu.
    let ff_android = Fingerprint::randomized_for_brand(BrowserBrand::Firefox, OsType::Android, 9);
    assert_eq!(ff_android.platform().as_str(), Some("Linux aarch64"));

    // Firefox and Safari generated profiles carry no battery, no network, and no Sec-CH-UA headers.
    for (os, browser, brand) in [
        (OsType::Windows, BrowserType::Firefox, BrowserBrand::Firefox),
        (OsType::Macos, BrowserType::Safari, BrowserBrand::Safari),
        (OsType::Ios, BrowserType::MobileSafari, BrowserBrand::Safari),
    ] {
        let opts = FingerprintOptions::builder()
            .os(os)
            .browser(browser)
            .browser_brand(brand)
            .do_not_track("1")
            .seed(17)
            .build()
            .expect("options build");
        let generated = FingerprintGenerator::generate_with(&opts);
        assert!(generated.profile.battery.is_none(), "{browser:?} {os:?}");
        assert!(generated.profile.network.is_none(), "{browser:?} {os:?}");
        assert_eq!(generated.profile.do_not_track.as_deref(), Some("1"));
        assert_eq!(generated.fingerprint.do_not_track().as_str(), Some("1"));
        assert_eq!(generated.headers.get("DNT").map(String::as_str), Some("1"));
        assert!(
            !generated.headers.keys().any(|k| k.starts_with("Sec-CH-UA")),
            "{browser:?} {os:?} leaked Sec-CH-UA headers: {:?}",
            generated.headers
        );
        let ordered = HeaderGenerator::generate(&generated, RequestContext::Navigation, None);
        assert!(ordered.iter().any(|(k, v)| k == "DNT" && v == "1"));
        assert!(!ordered.iter().any(|(k, _)| k.starts_with("Sec-CH-UA")));

        // CDP converter omits userAgentMetadata for non-Chromium/iOS and uses OS platform fallback.
        let cdp = FingerprintConverter::to_cdp_commands(&generated);
        let (_, ua_params) = cdp
            .iter()
            .find(|(m, _)| m == "Emulation.setUserAgentOverride")
            .expect("userAgent override present");
        assert!(ua_params.get("userAgentMetadata").is_none());
    }

    // Brave emits Sec-GPC: 1 by default and ProfileFingerprint round-trips do_not_track.
    let brave_opts = FingerprintOptions::builder()
        .os(OsType::Macos)
        .browser_brand(BrowserBrand::Brave)
        .do_not_track("1")
        .seed(23)
        .build()
        .expect("brave options");
    let brave = FingerprintGenerator::generate_with(&brave_opts);
    assert_eq!(brave.headers.get("Sec-GPC").map(String::as_str), Some("1"));
    assert_eq!(brave.headers.get("DNT").map(String::as_str), Some("1"));
    let roundtripped = brave
        .profile
        .to_fingerprint()
        .expect("brave profile roundtrips");
    assert_eq!(roundtripped.do_not_track().as_str(), Some("1"));
    let brave_cdp = FingerprintConverter::to_cdp_commands(&brave);
    let (_, brave_ua) = brave_cdp
        .iter()
        .find(|(m, _)| m == "Emulation.setUserAgentOverride")
        .expect("brave ua override");
    assert!(
        brave_ua["userAgentMetadata"]["formFactors"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );
}
