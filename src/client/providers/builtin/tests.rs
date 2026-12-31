use super::super::EvasionContext;
use super::shared::render;
use super::*;
use crate::identity::fingerprint::{
    BatteryProfile, BrandVersion, BrowserType, CanvasNoise, ClientHints, ConnectionProfile,
    Fingerprint, FingerprintBuilder, Geolocation, KeyboardLayout, MediaDevices, OsType, Spoof,
    StealthPolicy, WebRtcAddresses,
};

fn ctx_for(fp: &Fingerprint) -> EvasionContext<'_> {
    EvasionContext::new(fp)
}

fn built(builder: FingerprintBuilder) -> Fingerprint {
    builder.build().expect("the builder builds")
}

/// The Windows preset with these changes.
fn windows_with(change: impl FnOnce(FingerprintBuilder) -> FingerprintBuilder) -> Fingerprint {
    built(change(Fingerprint::windows_desktop().to_builder()))
}

/// A fingerprint that makes every provider apply.
fn everything() -> Fingerprint {
    windows_with(|b| {
        b.audio_noise(crate::identity::fingerprint::AudioNoise::Persistent)
            .media_devices((1, 1, 1))
            .policy(StealthPolicy::max())
            .fonts(["Arial"])
            .geolocation((1.0, 2.0))
            .webgl(crate::identity::fingerprint::WebGl::new("V", "R").ids("0x10de", "0x1f91"))
            .webrtc(("203.0.113.9", "10.0.0.2"))
            .client_hints(ClientHints {
                brands: vec![BrandVersion::new("Chromium", "124")],
                full_version_list: vec![BrandVersion::new("Chromium", "124.0.0.0")],
                platform: "Windows".to_owned(),
                platform_version: "15.0.0".to_owned(),
                architecture: "x86".to_owned(),
                bitness: "64".to_owned(),
                model: String::new(),
                ua_full_version: "124.0.0.0".to_owned(),
                mobile: false,
                ..ClientHints::default()
            })
    })
}

#[test]
fn localization_makes_every_intl_constructor_default_to_the_language() {
    let fp = built(
        Fingerprint::builder()
            .locale("ja-JP")
            .languages("ja-JP,ja;q=0.9"),
    );

    let script = LocalizationProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");

    for name in [
        "Collator",
        "NumberFormat",
        "PluralRules",
        "RelativeTimeFormat",
        "ListFormat",
        "DateTimeFormat",
        "DisplayNames",
        "Segmenter",
    ] {
        assert!(script.contains(&format!("'{name}'")), "{name}: {script}");
    }
    for method in [
        "toLocaleString",
        "toLocaleDateString",
        "toLocaleTimeString",
        "localeCompare",
    ] {
        assert!(script.contains(method), "{method}: {script}");
    }
    assert!(script.contains("const first = 'ja-JP';"), "{script}");
}

#[test]

fn a_phone_persona_loses_the_desktop_only_apis() {
    let fp = Fingerprint::android_mobile();

    let script = ApiPresenceProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");

    for gone in [
        "navigator.hid",
        "window.EyeDropper",
        "window.documentPictureInPicture",
        "navigator.windowControlsOverlay",
    ] {
        assert!(script.contains(gone), "{gone} in {script}");
    }
    assert!(
        !script.contains("navigator.share") && !script.contains("navigator.canShare"),
        "Chrome on Android has Web Share: {script}"
    );
    assert!(ApiPresenceProvider.applies(&fp));
}

#[test]
fn a_windows_persona_loses_the_barcode_detector() {
    let fp = Fingerprint::windows_desktop();

    let script = ApiPresenceProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");

    assert!(script.contains("window.BarcodeDetector"), "{script}");
    assert!(!script.contains("navigator.hid"), "a desktop has WebHID");
}

#[test]
fn a_firefox_persona_is_left_alone() {
    let firefox = built(
        Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Linux)
            .user_agent("Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"),
    );
    let no_user_agent = built(Fingerprint::builder().os_type(OsType::Android));

    assert!(!ApiPresenceProvider.applies(&firefox));
    assert!(
        !ApiPresenceProvider.applies(&no_user_agent),
        "without a user agent the persona is the host's own"
    );
}

#[test]
fn the_provider_removes_and_never_adds() {
    let script = ApiPresenceProvider
        .script(&ctx_for(&Fingerprint::android_mobile()))
        .expect("provider produces evasion script");

    assert!(script.contains("delete "), "{script}");
    assert!(
        !regex::Regex::new(r"(?:navigator|window)\.\w+\s*=[^=]")
            .expect("valid test regex")
            .is_match(&script),
        "no API is defined: {script}"
    );
}

#[test]

fn all_providers_are_priority_ordered() {
    let providers = all();
    assert_eq!(providers.len(), 34);
    let mut last = i32::MIN;
    for provider in &providers {
        assert!(
            provider.priority() >= last,
            "provider {} out of order",
            provider.name()
        );
        last = provider.priority();
    }
}

#[test]
fn provider_names_are_unique() {
    let providers = all();
    let mut names: Vec<&str> = providers.iter().map(|p| p.name()).collect();
    names.sort_unstable();
    let count = names.len();
    names.dedup();
    assert_eq!(names.len(), count, "duplicate provider name");
}

#[test]
fn webdriver_snippet_mentions_webdriver() {
    let fp = Fingerprint::windows_desktop();
    let script = WebdriverProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("webdriver"));
}

#[test]
fn webgl_substitutes_vendor_and_renderer() {
    let fp = Fingerprint::windows_desktop();
    let script = WebglProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("Google Inc. (NVIDIA)"));
    assert!(script.contains("37445"));
    assert!(script.contains("37446"));
}

#[test]
fn a_webgl_half_that_is_not_given_stays_the_browsers_own() {
    let fp = windows_with(|b| b.webgl(crate::identity::fingerprint::WebGl::renderer_only("R")));
    let script = WebglProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("const vendor = null;"), "{script}");
    assert!(script.contains("const renderer = 'R';"), "{script}");
}

#[test]
fn webgl_gpu_ids_are_not_exposed_to_pages() {
    let fp = everything();
    let script = WebglProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(!script.contains("__sbVendorId") && !script.contains("__sbRendererId"));
    assert!(!script.contains("0x10de"));
    assert!(!script.contains("0x1f91"));
}

#[test]
fn webgpu_names_the_maker_and_the_family_of_the_webgl_renderer() {
    let fp = Fingerprint::windows_desktop();
    let script = WebGpuProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("const vendor = 'nvidia';"), "{script}");
    assert!(
        script.contains("const architecture = 'lovelace';"),
        "{script}"
    );
    assert!(script.contains("const adapterless = false;"), "{script}");
    assert!(script.contains("GPUAdapterInfo.prototype"));
}

#[test]
fn a_mac_persona_has_an_apple_adapter_on_metal_and_a_phone_its_own_gpu() {
    let script = WebGpuProvider
        .script(&ctx_for(&Fingerprint::macos_desktop()))
        .expect("provider produces evasion script");
    assert!(script.contains("const vendor = 'apple';"), "{script}");
    assert!(
        script.contains("const architecture = 'metal-3';"),
        "{script}"
    );

    let script = WebGpuProvider
        .script(&ctx_for(&Fingerprint::android_mobile()))
        .expect("provider produces evasion script");
    assert!(script.contains("const vendor = 'qualcomm';"), "{script}");
    assert!(
        script.contains("const architecture = 'adreno-7xx';"),
        "{script}"
    );
}

#[test]
fn a_linux_persona_with_a_discrete_gpu_has_no_webgpu_adapter() {
    let fp = Fingerprint::linux_desktop();
    let script = WebGpuProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("const adapterless = true;"), "{script}");
    assert!(script.contains("requestAdapter"), "{script}");
}

#[test]
fn a_renderer_that_names_no_maker_leaves_webgpu_alone() {
    let fp = windows_with(|b| b.webgl(("Vendor", "Renderer")));
    assert!(WebGpuProvider.script(&ctx_for(&fp)).is_none());
    let fp = windows_with(|b| b.webgl(("Google Inc. (Intel)", "Intel(R) Iris(R) Xe Graphics")));
    let script = WebGpuProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("const vendor = 'intel';"), "{script}");
    assert!(
        script.contains("const architecture = 'gen-12-lp';"),
        "{script}"
    );
}

#[test]
fn canvas_noise_substitutes_seed() {
    let fp = Fingerprint::windows_desktop();
    let ctx = ctx_for(&fp);
    let seed = ctx.seed;
    let script = CanvasNoiseProvider
        .script(&ctx)
        .expect("provider produces evasion script");
    assert!(script.contains(&format!("{seed} >>> 0")));
}

#[test]
fn canvas_noise_runs_in_every_mode_that_asks_for_noise() {
    for (mode, runs) in [
        (CanvasNoise::Persistent, true),
        (CanvasNoise::Random, true),
        (CanvasNoise::Low, true),
        (CanvasNoise::Natural, false),
    ] {
        let fp = windows_with(|b| b.canvas_noise(mode));
        assert_eq!(CanvasNoiseProvider.applies(&fp), runs, "{mode:?}");
    }
}

#[test]
fn canvas_noise_low_touches_fewer_pixels_and_random_changes_the_seed() {
    let with = |mode| windows_with(|b| b.canvas_noise(mode));
    let full = CanvasNoiseProvider
        .script(&ctx_for(&with(CanvasNoise::Persistent)))
        .expect("provider produces evasion script");
    assert!(full.contains("const density = 1;"), "{full}");

    let low = CanvasNoiseProvider
        .script(&ctx_for(&with(CanvasNoise::Low)))
        .expect("provider produces evasion script");
    assert!(low.contains("const density = 8;"), "{low}");

    let fp = with(CanvasNoise::Random);
    let first = CanvasNoiseProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    let second = CanvasNoiseProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert_ne!(first, second, "Random draws a fresh seed for each context");
}

#[test]
fn audio_noise_is_seeded_unless_it_is_random() {
    let with = |noise| windows_with(|b| b.audio_noise(noise));
    let persistent = with(crate::identity::fingerprint::AudioNoise::Persistent);
    assert_eq!(
        AudioNoiseProvider.script(&ctx_for(&persistent)),
        AudioNoiseProvider.script(&ctx_for(&persistent))
    );
    let random = with(crate::identity::fingerprint::AudioNoise::Random);
    assert_ne!(
        AudioNoiseProvider.script(&ctx_for(&random)),
        AudioNoiseProvider.script(&ctx_for(&random))
    );
    assert!(!AudioNoiseProvider.applies(&with(crate::identity::fingerprint::AudioNoise::Natural)));
}

#[test]
fn the_hairline_fix_follows_the_headless_fixes_of_the_policy() {
    assert!(HairlineProvider.applies(&Fingerprint::windows_desktop()));
    let off = windows_with(|b| b.change_policy(|p| p.headless_fixes(false)));
    assert!(!HairlineProvider.applies(&off));
}

#[test]
fn the_keyboard_script_answers_the_persona_map() {
    let pair = regex::Regex::new(r"\['[A-Za-z0-9]+', '[^']+'\]").expect("valid test regex");
    let script_of = |fp: &Fingerprint| {
        KeyboardLayoutProvider
            .script(&ctx_for(fp))
            .expect("provider produces evasion script")
    };

    let german = windows_with(|b| b.locale("de-DE").keyboard_layout(KeyboardLayout::Qwertz));
    assert!(KeyboardLayoutProvider.applies(&german));
    let script = script_of(&german);
    assert_eq!(pair.find_iter(&script).count(), 48, "{script}");
    assert!(script.contains("['KeyY', 'z']"), "{script}");
    assert!(script.contains("['KeyZ', 'y']"), "{script}");
    assert!(script.contains("['Minus', 'ß']"), "{script}");
    assert!(script.contains("KeyboardLayoutMap.prototype"), "{script}");
    assert!(
        script.contains("proto[Symbol.iterator] = entries;"),
        "the iterator is the function `entries` is: {script}"
    );

    let french = windows_with(|b| b.keyboard_layout(KeyboardLayout::Azerty));
    let script = script_of(&french);
    assert!(script.contains("['KeyQ', 'a']"), "{script}");
    assert!(
        script.contains(r#"['Digit3', '"']"#),
        "a double quote needs no escape in a single-quoted string: {script}"
    );
    let american = windows_with(|b| b.keyboard_layout(KeyboardLayout::Qwerty));
    let script = script_of(&american);
    assert!(script.contains(r"['Backslash', '\\']"), "{script}");
    assert!(script.contains(r"['Quote', '\'']"), "{script}");
}

#[test]
fn the_keyboard_script_runs_for_a_chromium_persona_with_a_layout_only() {
    assert!(KeyboardLayoutProvider.applies(&Fingerprint::windows_desktop()));
    assert!(KeyboardLayoutProvider.applies(&Fingerprint::android_mobile()));

    // No locale, so no layout to claim.
    let natural = built(Fingerprint::builder().os_type(OsType::Windows));
    assert!(natural.keyboard_layout().is_natural());
    assert!(!KeyboardLayoutProvider.applies(&natural));
    assert!(
        Fingerprint::ios_mobile_safari()
            .keyboard_layout()
            .is_value()
    );
    assert!(!KeyboardLayoutProvider.applies(&Fingerprint::ios_mobile_safari()));
    // No protocol command delivers it, so native spoofing does not take it over.
    let native = windows_with(|b| b.native_spoofing(true));
    assert!(KeyboardLayoutProvider.applies(&native));
}

#[test]

fn a_phone_gpu_drops_the_desktop_compression_extensions() {
    let phone = Fingerprint::android_mobile();
    assert!(
        phone
            .webgl()
            .value()
            .and_then(|gl| gl.renderer.as_deref())
            .is_some_and(|renderer| renderer.contains("Adreno")),
        "the Android preset names a phone GPU"
    );

    let script = WebglProvider
        .script(&ctx_for(&phone))
        .expect("provider produces evasion script");

    for name in [
        "WEBGL_compressed_texture_s3tc",
        "WEBGL_compressed_texture_s3tc_srgb",
        "EXT_texture_compression_bptc",
        "EXT_texture_compression_rgtc",
    ] {
        assert!(script.contains(&format!("'{name}'")), "{name}: {script}");
    }
    assert!(script.contains("getSupportedExtensions"), "{script}");
    assert!(script.contains("function getExtension"), "{script}");
    assert!(
        script.contains("UNMASKED") || script.contains("37445"),
        "the renderer strings are still answered: {script}"
    );
}

#[test]
fn a_desktop_gpu_keeps_them() {
    for desktop in [
        Fingerprint::windows_desktop(),
        Fingerprint::macos_desktop(),
        Fingerprint::linux_desktop(),
    ] {
        let script = WebglProvider
            .script(&ctx_for(&desktop))
            .expect("provider produces evasion script");

        assert!(!script.contains("getSupportedExtensions"), "{script}");
        assert!(!script.contains("compressed_texture"), "{script}");
    }
}

#[test]

fn the_storage_script_carries_the_quota() {
    let fp = windows_with(|b| b.storage_quota(300_000_000_000_u64));
    assert!(StorageQuotaProvider.applies(&fp));

    let script = StorageQuotaProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");

    assert!(script.contains("const quota = 300000000000;"), "{script}");
    assert!(
        script.contains("StorageManager.prototype.estimate = sb.native("),
        "{script}"
    );
    assert!(
        script.contains("legacy.queryUsageAndQuota = sb.native("),
        "{script}"
    );
    assert!(
        script.contains("this !== navigator.webkitTemporaryStorage"),
        "the persistent storage keeps its own answer: {script}"
    );
    assert!(
        script.contains("answer.quota = quota;"),
        "the usage stays the real one: {script}"
    );

    let natural = built(Fingerprint::builder().os_type(OsType::Windows));
    assert!(natural.storage_quota().is_natural());
    assert!(!StorageQuotaProvider.applies(&natural));
    // A preset claims a quota, so it runs the provider.
    assert!(StorageQuotaProvider.applies(&Fingerprint::windows_desktop()));
}

#[test]

fn a_denied_geolocation_answers_permission_denied() {
    let fp = windows_with(|b| b.geolocation(Spoof::Off));
    assert!(GeolocationProvider.applies(&fp));
    let script = GeolocationProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("const block = true;"), "{script}");
    assert!(script.contains("PERMISSION_DENIED: 1"));

    let native = windows_with(|b| b.geolocation(Spoof::Off).native_spoofing(true));
    assert!(GeolocationProvider.applies(&native));
}

#[test]
fn a_geolocation_answers_without_a_prompt_unless_the_protocol_does() {
    let fp = windows_with(|b| b.geolocation(Geolocation::new(40.0, -74.0).accuracy(15.0)));
    assert!(GeolocationProvider.applies(&fp));
    let script = GeolocationProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("const block = false;"));
    assert!(script.contains("const allow = true;"));
    assert!(
        script.contains("latitude: 40,") && script.contains("accuracy: 15,"),
        "{script}"
    );

    let native = windows_with(|b| b.geolocation((40.0, -74.0)).native_spoofing(true));
    assert!(!GeolocationProvider.applies(&native));
    let natural = windows_with(|b| b.geolocation(Spoof::Natural));
    assert!(!GeolocationProvider.applies(&natural));
}

#[test]
fn noise_does_not_depend_on_a_running_generator() {
    let fp = windows_with(|b| b.audio_noise(crate::identity::fingerprint::AudioNoise::Persistent));
    for provider in [
        &CanvasNoiseProvider as &dyn EvasionProvider,
        &AudioNoiseProvider,
    ] {
        let script = provider
            .script(&ctx_for(&fp))
            .expect("provider produces evasion script");
        assert!(script.contains("Math.imul"), "{}", provider.name());
        assert!(!script.contains("1664525"), "{}", provider.name());
    }
}

#[test]
fn window_geometry_includes_screen_width() {
    let fp = Fingerprint::windows_desktop();
    let script = WindowGeometryProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("1920"));
}

#[test]
fn the_available_screen_is_the_one_given_or_the_screen_less_the_taskbar() {
    let derived = WindowGeometryProvider
        .script(&ctx_for(&Fingerprint::windows_desktop()))
        .expect("provider produces evasion script");
    assert!(
        derived.contains("availWidth: 1920, availHeight: 1040"),
        "{derived}"
    );
    let given = windows_with(|b| b.avail_screen((1900, 1000)));
    let script = WindowGeometryProvider
        .script(&ctx_for(&given))
        .expect("provider produces evasion script");
    assert!(
        script.contains("availWidth: 1900, availHeight: 1000"),
        "{script}"
    );
}

#[test]
fn only_the_settings_that_are_given_are_defined_on_the_screen() {
    let ratio_only = built(Fingerprint::builder().pixel_ratio(2.0));
    let script = WindowGeometryProvider
        .script(&ctx_for(&ratio_only))
        .expect("provider produces evasion script");
    assert!(script.contains("devicePixelRatio"), "{script}");
    assert!(
        !script.contains("width:") && !script.contains("colorDepth"),
        "{script}"
    );
    let nothing = built(Fingerprint::builder());
    assert!(!WindowGeometryProvider.applies(&nothing));
}

#[test]
fn media_codecs_answers_is_type_supported_and_decoding_info_too() {
    let fp = Fingerprint::windows_desktop();
    let script = MediaCodecsProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");

    for needle in [
        "canPlayType",
        "isTypeSupported",
        "ManagedMediaSource",
        "decodingInfo",
        "powerEfficient",
    ] {
        assert!(script.contains(needle), "{needle} in {script}");
    }
}

#[test]

fn the_headless_fixes_leave_match_media_to_the_browser() {
    let fp = Fingerprint::windows_desktop();
    let script = HeadlessProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(!script.contains("matchMedia"), "{script}");
    assert!(script.contains("visibilityState"), "{script}");
}

#[test]

fn headless_leaves_the_outer_window_size_to_window_geometry() {
    let fp = Fingerprint::windows_desktop();
    let script = HeadlessProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(!script.contains("outerWidth") && !script.contains("outerHeight"));
    let script = WindowGeometryProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("outerWidth") && script.contains("outerHeight"));
}

#[test]
fn plugins_lists_pdf_viewers() {
    let fp = Fingerprint::windows_desktop();
    let script = PluginsProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("PDF Viewer"));
    assert!(script.contains("application/pdf"));
}

#[test]
fn battery_defaults_are_emitted() {
    let fp = Fingerprint::windows_desktop();
    let script = BatteryProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("getBattery"));
    assert!(script.contains("Infinity"));
}

#[test]
fn an_api_that_is_off_is_removed_and_not_stubbed() {
    let off = windows_with(|b| {
        b.battery(Spoof::Off)
            .connection(Spoof::Off)
            .bluetooth(Spoof::Off)
            .client_hints(Spoof::Off)
            .webrtc(Spoof::Off)
    });
    for (provider, needle) in [
        (
            &BatteryProvider as &dyn EvasionProvider,
            "delete Object.getPrototypeOf(navigator).getBattery",
        ),
        (&ConnectionProvider, "delete proto.connection"),
        (
            &BluetoothProvider,
            "delete Object.getPrototypeOf(navigator).bluetooth",
        ),
        (&ClientHintsProvider, "delete proto.userAgentData"),
        (&WebRtcProvider, "delete window[name]"),
    ] {
        assert!(provider.applies(&off), "{}", provider.name());
        let script = provider
            .script(&ctx_for(&off))
            .expect("provider produces evasion script");
        assert!(script.contains(needle), "{}: {script}", provider.name());
    }
}

#[test]
fn bluetooth_reports_whether_the_adapter_is_there() {
    for (present, word) in [(true, "true"), (false, "false")] {
        let fp = windows_with(|b| b.bluetooth(present));
        let script = BluetoothProvider
            .script(&ctx_for(&fp))
            .expect("provider produces evasion script");
        assert!(
            script.contains(&format!("Promise.resolve({word})")),
            "{script}"
        );
        assert!(
            script.contains("proto.getAvailability = sb.native("),
            "{script}"
        );
    }
}

#[test]
fn speech_and_media_devices_that_are_off_list_nothing() {
    let off = windows_with(|b| b.speech_voices(Spoof::Off).media_devices(Spoof::Off));
    let voices = SpeechProvider
        .script(&ctx_for(&off))
        .expect("provider produces evasion script");
    assert!(voices.contains("const voices = [];"), "{voices}");
    let devices = MediaDevicesProvider
        .script(&ctx_for(&off))
        .expect("provider produces evasion script");
    assert!(devices.contains("const devices = [];"), "{devices}");
}

#[test]
fn media_devices_are_the_counts_given_and_not_a_guess() {
    let fp = windows_with(|b| b.media_devices(MediaDevices::counts(2, 0, 1)));
    let script = MediaDevicesProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(
        script.contains("i < 2; i++) out.push({ deviceId: 'audioinput-'"),
        "{script}"
    );
    assert!(
        script.contains("i < 0; i++) out.push({ deviceId: 'audiooutput-'"),
        "{script}"
    );
}

#[test]
fn webrtc_replaces_the_addresses_it_is_given_and_no_other() {
    let fp = windows_with(|b| b.webrtc(WebRtcAddresses::new("203.0.113.9", "10.0.0.2")));
    let script = WebRtcProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("'203.0.113.9'") && script.contains("'10.0.0.2'"));
    let filter = windows_with(|b| b.webrtc(Spoof::Natural));
    assert!(
        WebRtcProvider.applies(&filter),
        "the balanced policy filters"
    );
    let script = WebRtcProvider
        .script(&ctx_for(&filter))
        .expect("provider produces evasion script");
    assert!(script.contains("const publicIp = '';"), "{script}");
}

#[test]
fn client_hints_only_applies_when_set() {
    let fp = everything();
    assert!(ClientHintsProvider.applies(&fp));
    let script = ClientHintsProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("userAgentData"));
    assert!(script.contains("Chromium"));

    let fp = Fingerprint::windows_desktop();
    assert!(!ClientHintsProvider.applies(&fp));
}

#[test]
fn the_time_zone_and_languages_are_scripted_unless_the_protocol_does_them() {
    let fp = Fingerprint::windows_desktop();
    assert!(TimezoneProvider.applies(&fp) && LocalizationProvider.applies(&fp));
    let native = windows_with(|b| b.native_spoofing(true));
    assert!(!TimezoneProvider.applies(&native) && !LocalizationProvider.applies(&native));
    let none = built(Fingerprint::builder());
    assert!(!TimezoneProvider.applies(&none) && !LocalizationProvider.applies(&none));
}

#[test]
fn languages_follow_the_list_given_then_the_accept_language_then_the_locale() {
    let languages = |builder: FingerprintBuilder| {
        let fp = built(builder);
        LocalizationProvider
            .script(&ctx_for(&fp))
            .expect("provider produces evasion script")
    };
    let given = languages(Fingerprint::builder().languages("fr-FR,fr;q=0.9"));
    assert!(given.contains("Object.freeze(['fr-FR', 'fr'])"), "{given}");
    let accept = languages(Fingerprint::builder().accept_languages("it-IT,it;q=0.9"));
    assert!(accept.contains("['it-IT', 'it']"), "{accept}");
    let locale = languages(Fingerprint::builder().locale("de-DE"));
    assert!(
        locale.contains("['de-DE', 'de', 'en-US', 'en']"),
        "{locale}"
    );
}

#[test]
fn navigator_defines_only_what_is_given() {
    let fp = built(
        Fingerprint::builder()
            .hardware_concurrency(4)
            .vendor("Test Inc."),
    );
    let script = NavigatorPropsProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains("'hardwareConcurrency'") && script.contains("'vendor'"));
    for untouched in [
        "platform",
        "userAgent",
        "appVersion",
        "deviceMemory",
        "productSub",
    ] {
        assert!(
            !script.contains(&format!("'{untouched}'")),
            "{untouched}: {script}"
        );
    }
}

#[test]
fn a_given_app_version_is_scripted_even_when_the_protocol_does_the_agent() {
    let fp = windows_with(|b| b.app_version("5.0 (Custom)").native_spoofing(true));
    let script = NavigatorPropsProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(
        script.contains("'appVersion'") && script.contains("5.0 (Custom)"),
        "{script}"
    );
    assert!(!script.contains("'userAgent'"), "{script}");
}

#[test]
fn tracker_block_gated_by_the_policy() {
    let fp = Fingerprint::windows_desktop();
    assert!(!TrackerBlockProvider.applies(&fp));
    let blocking = windows_with(|b| b.block_trackers(true));
    assert!(TrackerBlockProvider.applies(&blocking));
}

#[test]
fn native_tostring_runs_first() {
    let providers = all();
    assert_eq!(providers[0].name(), "native_tostring");
}

#[test]
fn no_snippet_names_a_page_visible_global() {
    let fp = everything();
    for provider in all() {
        let Some(script) = provider.script(&ctx_for(&fp)) else {
            continue;
        };
        for forbidden in [
            "window.__sb",
            "__sbNative",
            "__sbVendorId",
            "__sbRenderer",
            "__sbBlocked",
        ] {
            assert!(
                !script.contains(forbidden),
                "{} leaves {forbidden} on the page",
                provider.name()
            );
        }
    }
}

#[test]
fn no_marker_is_left_unfilled() {
    let marker = regex::Regex::new(r"@[A-Z][A-Z_]*@").expect("valid test regex");
    let fp = everything();
    for provider in all() {
        let Some(script) = provider.script(&ctx_for(&fp)) else {
            continue;
        };
        assert!(
            !marker.is_match(&script),
            "{} has an unfilled marker: {:?}",
            provider.name(),
            marker.find(&script).map(|m| m.as_str())
        );
    }
}

#[test]
fn providers_that_cannot_work_emit_nothing() {
    let fp = everything();
    let provider: &dyn EvasionProvider = &PrepareStackTraceProvider;
    assert!(!provider.applies(&fp), "{}", provider.name());
    assert!(
        provider.script(&ctx_for(&fp)).is_none(),
        "{}",
        provider.name()
    );
}

#[test]
fn a_number_that_rust_prints_as_inf_reaches_javascript_as_infinity() {
    let fp = windows_with(|b| {
        b.battery(BatteryProfile {
            charging: false,
            level: f64::INFINITY,
            charging_time: f64::NEG_INFINITY,
            discharging_time: f64::NAN,
        })
        .connection(ConnectionProfile {
            effective_type: "4g".to_owned(),
            rtt: 1,
            downlink: f64::INFINITY,
            save_data: false,
        })
        .device_memory(f64::INFINITY)
        .pixel_ratio(f64::INFINITY)
        .geolocation(Geolocation::new(f64::NAN, 0.0))
    });
    let ident = regex::Regex::new(r"\binf\b|\bnan\b").expect("valid test regex");
    for provider in [
        &BatteryProvider as &dyn EvasionProvider,
        &ConnectionProvider,
        &NavigatorPropsProvider,
        &WindowGeometryProvider,
        &GeolocationProvider,
    ] {
        let script = provider
            .script(&ctx_for(&fp))
            .expect("provider produces evasion script");
        assert!(
            !ident.is_match(&script),
            "{} prints a Rust float",
            provider.name()
        );
    }
    let battery = BatteryProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(battery.contains("level: Infinity"));
    assert!(battery.contains("chargingTime: -Infinity"));
    assert!(battery.contains("dischargingTime: NaN"));
}

#[test]
fn text_from_a_fingerprint_is_escaped() {
    let fp = windows_with(|b| b.user_agent("a'; evil(); '\\"));
    let script = NavigatorPropsProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    assert!(script.contains(r"'a\'; evil(); \'\\'"));
}

#[test]
fn render_fills_each_marker_once_and_never_searches_what_it_filled() {
    let out = render(
        "a @ONE@ b @TWO@ c @UNKNOWN@ d @ e",
        &[("ONE", "@TWO@"), ("TWO", "2")],
    );
    assert_eq!(out, "a @TWO@ b 2 c @UNKNOWN@ d @ e");
    assert_eq!(render("no markers", &[]), "no markers");
    assert_eq!(render("trailing @", &[]), "trailing @");
    assert!(render("@SB@", &[]).starts_with("const sb ="));
}

#[test]
fn dom_rect_provider_is_priority_58_deterministic_and_patches_element_and_range() {
    assert_eq!(DomRectProvider.name(), "dom_rect");
    assert_eq!(DomRectProvider.priority(), 58);

    assert!(!DomRectProvider.applies(&Fingerprint::default()));
    let canvas_only = built(
        Fingerprint::builder().canvas_noise(crate::identity::fingerprint::CanvasNoise::Persistent),
    );
    let fonts_only = built(Fingerprint::builder().fonts(["Arial"]));
    assert!(DomRectProvider.applies(&canvas_only));
    assert!(DomRectProvider.applies(&fonts_only));

    let first = built(
        Fingerprint::builder()
            .canvas_noise(crate::identity::fingerprint::CanvasNoise::Persistent)
            .seed(42),
    );
    let second = built(
        Fingerprint::builder()
            .canvas_noise(crate::identity::fingerprint::CanvasNoise::Persistent)
            .seed(43),
    );
    let script_a1 = DomRectProvider
        .script(&ctx_for(&first))
        .expect("provider produces evasion script");
    let script_a2 = DomRectProvider
        .script(&ctx_for(&first))
        .expect("provider produces evasion script");
    let script_b = DomRectProvider
        .script(&ctx_for(&second))
        .expect("provider produces evasion script");
    assert_eq!(script_a1, script_a2);
    assert_ne!(script_a1, script_b);

    for needle in [
        "Element.prototype",
        "Range.prototype",
        "getBoundingClientRect",
        "getClientRects",
        "new DOMRect(x, y, w, h)",
        "right: x + w, bottom: y + h",
        "2e-4",
        "sb.native(",
    ] {
        assert!(script_a1.contains(needle), "missing {needle}");
    }
}

#[test]
fn canvas_noise_provider_patches_measure_text_and_offscreen_canvas() {
    let fp = windows_with(|b| {
        b.canvas_noise(crate::identity::fingerprint::CanvasNoise::Persistent)
            .seed(1234)
    });
    let script = CanvasNoiseProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    for needle in [
        "measureText",
        "actualBoundingBoxLeft",
        "actualBoundingBoxRight",
        "OffscreenCanvasRenderingContext2D",
        "OffscreenCanvas",
        "convertToBlob",
        "CanvasRenderingContext2D.prototype.getImageData",
    ] {
        assert!(script.contains(needle), "missing {needle}");
    }
}

#[test]
fn audio_noise_provider_patches_analyser_methods_and_latency_on_prototypes() {
    let fp = windows_with(|b| {
        b.audio_noise(crate::identity::fingerprint::AudioNoise::Persistent)
            .seed(77)
    });
    let script = AudioNoiseProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    for needle in [
        "AnalyserNode.prototype.getFloatFrequencyData",
        "AnalyserNode.prototype.getByteFrequencyData",
        "AnalyserNode.prototype.getFloatTimeDomainData",
        "AnalyserNode.prototype.getByteTimeDomainData",
        "AudioContext.prototype, 'baseLatency'",
        "AudioContext.prototype, 'outputLatency'",
        "AudioDestinationNode.prototype, 'maxChannelCount'",
        "return 2;",
    ] {
        assert!(script.contains(needle), "missing {needle}");
    }
}

#[test]
fn webgl_provider_fixes_webgl2_enums_separates_gpu_caps_and_noises_read_pixels() {
    let desktop_no_canvas =
        windows_with(|b| b.canvas_noise(crate::identity::fingerprint::CanvasNoise::Natural));
    let desktop_script = WebglProvider
        .script(&ctx_for(&desktop_no_canvas))
        .expect("provider produces evasion script");
    assert!(!desktop_script.contains("35864"));
    for needle in [
        "parameter === 32883 || parameter === 35071",
        "parameter === 35376 || parameter === 35377",
        "return 65536;",
        "parameter === 35375",
        "return 84;",
        "parameter === 37154 || parameter === 37157",
        "return 64;",
        "parameter === 35076",
        "return -8;",
        "parameter === 35077",
        "return 7;",
        "const maxVertexUniformVectors = 4096;",
        "const maxCombinedTexUnits = 80;",
    ] {
        assert!(desktop_script.contains(needle), "missing {needle}");
    }
    assert!(!desktop_script.contains("context.prototype.readPixels"));

    let mac = Fingerprint::macos_desktop();
    let mac_script = WebglProvider
        .script(&ctx_for(&mac))
        .expect("provider produces evasion script");
    assert!(mac_script.contains("const maxVertexUniformVectors = 1024;"));
    assert!(mac_script.contains("const maxCombinedTexUnits = 32;"));

    let android = Fingerprint::android_mobile();
    let android_script = WebglProvider
        .script(&ctx_for(&android))
        .expect("provider produces evasion script");
    assert!(android_script.contains("const maxVertexUniformVectors = 1024;"));
    assert!(android_script.contains("const maxCombinedTexUnits = 32;"));

    let with_canvas = windows_with(|b| {
        b.canvas_noise(crate::identity::fingerprint::CanvasNoise::Persistent)
            .seed(999)
    });
    let canvas_script = WebglProvider
        .script(&ctx_for(&with_canvas))
        .expect("provider produces evasion script");
    assert!(canvas_script.contains("context.prototype.readPixels"));
    assert!(canvas_script.contains("const channels = stride === 4 ? 3 : stride;"));
}

#[test]
fn cdp_marker_provider_filters_eval_frames_without_prepare_stack_trace() {
    let fp = Fingerprint::windows_desktop();
    let script = CdpMarkerProvider
        .script(&ctx_for(&fp))
        .expect("provider produces evasion script");
    for needle in [
        "UtilityScript.",
        "__webdriver_evaluate",
        "evaluate (at <anonymous>:",
        "devtools://",
        "ExecutionContext.evaluate",
        "InjectedScript.",
    ] {
        assert!(script.contains(needle), "missing {needle}");
    }
    for provider in all() {
        if let Some(body) = provider.script(&ctx_for(&everything())) {
            assert!(
                !body.contains("prepareStackTrace"),
                "{} must never touch Error.prepareStackTrace",
                provider.name()
            );
        }
    }
}

#[test]
fn window_geometry_sets_is_extended_and_client_hints_include_wow64_and_form_factors() {
    let non_native = windows_with(|b| {
        b.policy(StealthPolicy::balanced())
            .client_hints(ClientHints {
                platform: "Windows".to_owned(),
                wow64: true,
                form_factors: vec!["Desktop".to_owned()],
                ..ClientHints::default()
            })
    });
    let geom_js = WindowGeometryProvider
        .script(&ctx_for(&non_native))
        .expect("provider produces evasion script");
    assert!(geom_js.contains("isExtended"));
    let ch_js = ClientHintsProvider
        .script(&ctx_for(&non_native))
        .expect("provider produces evasion script");
    assert!(ch_js.contains("wow64: true"));
    assert!(ch_js.contains("formFactors: ['Desktop']"));

    let native = windows_with(|builder| {
        let mut policy = StealthPolicy::balanced();
        policy.native_spoofing = true;
        builder.policy(policy)
    });
    let native_geom_js = WindowGeometryProvider
        .script(&ctx_for(&native))
        .expect("provider produces evasion script");
    assert!(native_geom_js.contains("Screen.prototype, 'isExtended'"));
}

#[test]
fn chromium_only_providers_do_not_apply_to_firefox_or_safari() {
    let chrome_fp = windows_with(|b| b.policy(StealthPolicy::max()));
    let firefox_fp = built(
        Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Linux)
            .policy(StealthPolicy::max()),
    );
    let safari_fp = built(
        Fingerprint::builder()
            .browser_type(BrowserType::MobileSafari)
            .os_type(OsType::Ios)
            .policy(StealthPolicy::max()),
    );

    assert!(ChromeRuntimeProvider.applies(&chrome_fp));
    assert!(!ChromeRuntimeProvider.applies(&firefox_fp));
    assert!(!ChromeRuntimeProvider.applies(&safari_fp));

    assert!(BatteryProvider.applies(&chrome_fp));
    assert!(!BatteryProvider.applies(&firefox_fp));
    assert!(!BatteryProvider.applies(&safari_fp));

    assert!(BluetoothProvider.applies(&chrome_fp));
    assert!(!BluetoothProvider.applies(&firefox_fp));
    assert!(!BluetoothProvider.applies(&safari_fp));
}

#[test]
fn webgl_provider_uses_engine_specific_vendor_renderer_and_glsl_strings() {
    let chrome_fp = windows_with(|b| {
        b.webgl(crate::identity::fingerprint::WebGl::new(
            "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, GeForce RTX 3070)",
        ))
    });
    let firefox_fp = built(
        Fingerprint::builder()
            .browser_type(BrowserType::Firefox)
            .os_type(OsType::Linux)
            .webgl(crate::identity::fingerprint::WebGl::new(
                "Mozilla", "Mozilla",
            )),
    );
    let safari_fp = built(
        Fingerprint::builder()
            .browser_type(BrowserType::MobileSafari)
            .os_type(OsType::Ios)
            .webgl(crate::identity::fingerprint::WebGl::new(
                "Apple Inc.",
                "Apple GPU",
            )),
    );

    let chrome_js = WebglProvider
        .script(&ctx_for(&chrome_fp))
        .expect("provider produces evasion script");
    assert!(chrome_js.contains("'WebKit'"));
    assert!(chrome_js.contains("'WebKit WebGL'"));
    assert!(chrome_js.contains("OpenGL ES GLSL ES 3.00 Chromium"));

    let firefox_js = WebglProvider
        .script(&ctx_for(&firefox_fp))
        .expect("provider produces evasion script");
    assert!(firefox_js.contains("'Mozilla'"));
    assert!(!firefox_js.contains("'WebKit'"));
    assert!(!firefox_js.contains("Chromium"));
    assert!(firefox_js.contains("'WebGL GLSL ES 3.00'"));
    assert!(firefox_js.contains("'WebGL GLSL ES 1.0'"));

    let safari_js = WebglProvider
        .script(&ctx_for(&safari_fp))
        .expect("provider produces evasion script");
    assert!(safari_js.contains("'WebKit'"));
    assert!(safari_js.contains("'WebKit WebGL'"));
    assert!(!safari_js.contains("Chromium"));
    assert!(safari_js.contains("'WebGL GLSL ES 3.00'"));
    assert!(safari_js.contains("'WebGL GLSL ES 1.0'"));
}

#[test]
fn media_codecs_provider_blocks_ogg_and_webm_vp_leaks_on_safari() {
    let safari_fp = built(
        Fingerprint::builder()
            .browser_type(BrowserType::MobileSafari)
            .os_type(OsType::Ios),
    );
    let script = MediaCodecsProvider
        .script(&ctx_for(&safari_fp))
        .expect("provider produces evasion script");
    assert!(
        script.contains("ogg") && script.contains("vorbis"),
        "Safari media codecs guard must prevent Chromium Ogg/Vorbis from leaking through"
    );
}

#[test]
fn firefox_desktop_and_android_emit_gecko_surface_without_chromium_leaks() {
    let ff_win = Fingerprint::firefox_desktop();
    let ff_android = Fingerprint::firefox_android();

    let nav_win = NavigatorPropsProvider
        .script(&ctx_for(&ff_win))
        .expect("provider produces evasion script");
    assert!(nav_win.contains("'oscpu'"));
    assert!(nav_win.contains("Windows NT 10.0; Win64; x64"));
    assert!(nav_win.contains("'buildID'"));
    assert!(nav_win.contains("20181001000000"));
    assert!(nav_win.contains("20100101"));
    assert!(nav_win.contains("deviceMemory"));
    assert!(nav_win.contains("window.chrome"));
    assert!(nav_win.contains("userAgentData"));

    let nav_android = NavigatorPropsProvider
        .script(&ctx_for(&ff_android))
        .expect("provider produces evasion script");
    assert!(nav_android.contains("Linux aarch64"));
    assert!(nav_android.contains("'buildID'"));

    let plugins_win = PluginsProvider
        .script(&ctx_for(&ff_win))
        .expect("provider produces evasion script");
    assert!(plugins_win.contains("PDF Viewer"));
    assert!(plugins_win.contains("pdfViewerEnabled', function () { return true; }"));

    let plugins_android = PluginsProvider
        .script(&ctx_for(&ff_android))
        .expect("provider produces evasion script");
    assert!(!plugins_android.contains("Chrome PDF Viewer"));
    assert!(plugins_android.contains("pdfViewerEnabled', function () { return false; }"));

    let bootstrap = all()
        .into_iter()
        .filter(|p| p.applies(&ff_win))
        .filter_map(|p| p.script(&ctx_for(&ff_win)))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!bootstrap.contains("window.chrome.runtime"));
    assert!(!bootstrap.contains("function getBattery"));
    assert!(bootstrap.contains("'getBattery'"));
    assert!(!bootstrap.contains("OpenGL ES GLSL ES 3.00 Chromium"));
}

#[test]
fn safari_macos_and_ios_emit_webkit_surface_without_chrome_leaks() {
    for fp in [
        Fingerprint::safari_macos(),
        Fingerprint::ios_mobile_safari(),
    ] {
        let nav = NavigatorPropsProvider
            .script(&ctx_for(&fp))
            .expect("provider produces evasion script");
        assert!(nav.contains("window.safari"), "{nav}");
        assert!(nav.contains("Apple Computer, Inc."));
        assert!(nav.contains("20030107"));
        assert!(nav.contains("deviceMemory"));
        assert!(nav.contains("window.chrome"));
        assert!(nav.contains("userAgentData"));
    }

    let mac_plugins = PluginsProvider
        .script(&ctx_for(&Fingerprint::safari_macos()))
        .expect("provider produces evasion script");
    assert!(mac_plugins.contains("WebKit built-in PDF"));
    assert!(mac_plugins.contains("pdfViewerEnabled', function () { return true; }"));

    let ios_plugins = PluginsProvider
        .script(&ctx_for(&Fingerprint::ios_mobile_safari()))
        .expect("provider produces evasion script");
    assert!(!ios_plugins.contains("Chrome PDF Viewer"));
    assert!(ios_plugins.contains("pdfViewerEnabled', function () { return false; }"));
}

#[test]
fn chromium_forks_emit_brave_edge_opera_and_vivaldi_surfaces() {
    let brave = Fingerprint::brave_desktop();
    let brave_nav = NavigatorPropsProvider
        .script(&ctx_for(&brave))
        .expect("provider produces evasion script");
    assert!(brave_nav.contains("'brave'") && brave_nav.contains("isBrave"));
    let brave_ch = ClientHintsProvider
        .script(&ctx_for(&brave))
        .expect("provider produces evasion script");
    assert!(brave_ch.contains("Brave"));

    let opera = Fingerprint::opera_desktop();
    let opera_ch = ClientHintsProvider
        .script(&ctx_for(&opera))
        .expect("provider produces evasion script");
    assert!(opera_ch.contains("Opera") && opera_ch.contains("136"));
    let opera_nav = NavigatorPropsProvider
        .script(&ctx_for(&opera))
        .expect("provider produces evasion script");
    assert!(!opera_nav.contains("isBrave"));

    let vivaldi = Fingerprint::vivaldi_desktop();
    let vivaldi_nav = NavigatorPropsProvider
        .script(&ctx_for(&vivaldi))
        .expect("provider produces evasion script");
    assert!(!vivaldi_nav.contains("isBrave"));
    assert!(ChromeRuntimeProvider.applies(&vivaldi));
}

#[test]
fn builtin_providers_close_navigator_sensor_font_and_storage_gaps() {
    let win = Fingerprint::windows_desktop();
    let win_nav = NavigatorPropsProvider
        .script(&ctx_for(&win))
        .expect("provider produces evasion script");
    for needle in [
        "'appCodeName'",
        "'appName'",
        "'product'",
        "'vendorSub'",
        "'cookieEnabled'",
        "'onLine'",
        "'globalPrivacyControl'",
        "'javaEnabled'",
        "delete proto.taintEnabled",
        "'devicePosture'",
        "type: 'continuous'",
        "'locks'",
        "'credentials'",
        "'serviceWorker'",
        "'wakeLock'",
        "'mediaSession'",
        "[null, null, null, null]",
        "DeviceOrientationEvent.prototype",
        "DeviceMotionEvent.prototype",
    ] {
        assert!(
            win_nav.contains(needle),
            "chrome desktop nav missing {needle}"
        );
    }
    let win_fonts = FontsProvider
        .script(&ctx_for(&windows_with(|b| b.fonts(["Arial", "Segoe UI"]))))
        .expect("provider produces evasion script");
    assert!(win_fonts.contains("window.queryLocalFonts = sb.native"));
    let win_storage = StorageQuotaProvider
        .script(&ctx_for(&win))
        .expect("provider produces evasion script");
    assert!(win_storage.contains("StorageManager.prototype.persisted"));
    assert!(win_storage.contains("Promise.resolve(false)"));

    let android = Fingerprint::android_mobile();
    let android_plugins = PluginsProvider
        .script(&ctx_for(&android))
        .expect("provider produces evasion script");
    assert!(android_plugins.contains("length: { value: 0 }"));
    assert!(android_plugins.contains("Symbol.iterator"));
    let android_nav = NavigatorPropsProvider
        .script(&ctx_for(&android))
        .expect("provider produces evasion script");
    assert!(android_nav.contains("const isMobile = true;"));
    assert!(!android_nav.contains("type: 'continuous'"));

    let firefox = Fingerprint::firefox_desktop();
    let ff_nav = NavigatorPropsProvider
        .script(&ctx_for(&firefox))
        .expect("provider produces evasion script");
    for needle in [
        "proto.taintEnabled = sb.native",
        "delete proto.setAppBadge",
        "delete proto.clearAppBadge",
        "delete proto.share",
        "delete proto.canShare",
        "'bluetooth'",
        "'contacts'",
        "'xr'",
        "'EyeDropper'",
        "'documentPictureInPicture'",
        "'BarcodeDetector'",
        "'storageBuckets'",
        "'cpuPerformance'",
        "'AmbientLightSensor'",
        "delete window.queryLocalFonts",
    ] {
        assert!(
            ff_nav.contains(needle),
            "firefox desktop nav missing {needle}"
        );
    }
    assert!(WebGpuProvider.applies(&firefox));
    let ff_webgpu = WebGpuProvider
        .script(&ctx_for(&firefox))
        .expect("provider produces evasion script");
    assert!(ff_webgpu.contains("delete GPUAdapter.prototype.requestAdapterInfo"));

    let safari = Fingerprint::safari_macos();
    let safari_nav = NavigatorPropsProvider
        .script(&ctx_for(&safari))
        .expect("provider produces evasion script");
    for needle in [
        "delete proto.login",
        "'audioSession'",
        "'serial'",
        "delete proto.taintEnabled",
        "delete window.queryLocalFonts",
    ] {
        assert!(
            safari_nav.contains(needle),
            "safari macos nav missing {needle}"
        );
    }
    assert!(!safari_nav.contains("'standalone'"));
    assert!(safari_nav.contains("'EyeDropper'") && safari_nav.contains("'bluetooth'"));
    assert!(WebGpuProvider.applies(&safari));
    let safari_webgpu = WebGpuProvider
        .script(&ctx_for(&safari))
        .expect("provider produces evasion script");
    assert!(safari_webgpu.contains("delete GPUAdapter.prototype.requestAdapterInfo"));

    let ios = Fingerprint::ios_mobile_safari();
    let ios_nav = NavigatorPropsProvider
        .script(&ctx_for(&ios))
        .expect("provider produces evasion script");
    assert!(ios_nav.contains("'standalone'") && ios_nav.contains("'audioSession'"));
    let ios_plugins = PluginsProvider
        .script(&ctx_for(&ios))
        .expect("provider produces evasion script");
    assert!(ios_plugins.contains("length: { value: 0 }"));
    assert!(WebGpuProvider.applies(&ios));
}

#[test]
fn session_script_retains_plugins_and_connection_for_mobile_and_non_chromium_personas() {
    use crate::client::evasions::session_script;

    // Desktop Chromium without explicit connection override leaves plugins and connection native.
    let win_chrome = Fingerprint::randomized(OsType::Windows, 7);
    let win_session = session_script(&win_chrome);
    assert!(!win_session.contains("PluginArray.prototype"));
    assert!(!win_session.contains("NetworkInformation.prototype"));

    // Explicit connection override or Spoof::Off on desktop Chromium activates ConnectionProvider.
    let explicit_conn = Fingerprint::windows_desktop()
        .to_builder()
        .connection(ConnectionProfile {
            effective_type: "3g".to_owned(),
            rtt: 250,
            downlink: 1.5,
            save_data: true,
        })
        .build()
        .expect("desktop chrome with explicit connection");
    let explicit_session = session_script(&explicit_conn);
    assert!(!explicit_session.contains("PluginArray.prototype"));
    assert!(explicit_session.contains("NetworkInformation.prototype"));
    assert!(explicit_session.contains("'3g'"));

    let conn_off = Fingerprint::windows_desktop()
        .to_builder()
        .connection(Spoof::Off)
        .build()
        .expect("desktop chrome with connection off");
    let off_session = session_script(&conn_off);
    assert!(off_session.contains("delete proto.connection"));

    // Mobile Chromium keeps PluginsProvider active so desktop PDF plugins never leak.
    for mobile in [
        Fingerprint::android_mobile(),
        Fingerprint::randomized(OsType::Android, 19),
    ] {
        let mobile_session = session_script(&mobile);
        assert!(mobile_session.contains("emptyPlugins"));
        assert!(
            mobile_session
                .contains("sb.getter(proto, 'pdfViewerEnabled', function () { return false; })")
        );
    }

    // Firefox and Safari personas keep both plugins and connection masking active.
    let safari_session = session_script(&Fingerprint::safari_macos());
    assert!(safari_session.contains("WebKit built-in PDF"));
    assert!(safari_session.contains("delete proto.connection"));

    let ios_session = session_script(&Fingerprint::ios_mobile_safari());
    assert!(ios_session.contains("emptyPlugins"));
    assert!(ios_session.contains("delete proto.connection"));

    let ff_desktop_session = session_script(&Fingerprint::firefox_desktop());
    assert!(ff_desktop_session.contains("delete proto.connection"));
    assert!(ff_desktop_session.contains("PluginArray.prototype"));

    let ff_android_session = session_script(&Fingerprint::firefox_android());
    assert!(ff_android_session.contains("emptyPlugins"));
    assert!(ff_android_session.contains("delete proto.connection"));
}

#[test]
fn do_not_track_defaults_and_overrides_align_across_window_and_worker() {
    for fp in [
        Fingerprint::windows_desktop(),
        Fingerprint::edge_desktop(),
        Fingerprint::brave_desktop(),
        Fingerprint::opera_desktop(),
        Fingerprint::vivaldi_desktop(),
        Fingerprint::safari_macos(),
        Fingerprint::ios_mobile_safari(),
        Fingerprint::android_mobile(),
    ] {
        let win = NavigatorPropsProvider
            .script(&ctx_for(&fp))
            .expect("navigator window script");
        let worker = NavigatorPropsProvider
            .worker_script(&ctx_for(&fp))
            .expect("navigator worker script");
        assert!(
            win.contains("sb.getter(proto, 'doNotTrack', function () { return null; })"),
            "expected null doNotTrack in window for {:?}",
            fp.browser_brand()
        );
        assert!(
            worker.contains("sb.getter(proto, 'doNotTrack', function () { return null; })"),
            "expected null doNotTrack in worker for {:?}",
            fp.browser_brand()
        );
    }

    for ff in [
        Fingerprint::firefox_desktop(),
        Fingerprint::firefox_android(),
    ] {
        let win = NavigatorPropsProvider
            .script(&ctx_for(&ff))
            .expect("firefox window script");
        let worker = NavigatorPropsProvider
            .worker_script(&ctx_for(&ff))
            .expect("firefox worker script");
        assert!(
            win.contains("sb.getter(proto, 'doNotTrack', function () { return 'unspecified'; })")
        );
        assert!(
            worker
                .contains("sb.getter(proto, 'doNotTrack', function () { return 'unspecified'; })")
        );
    }

    let explicit = Fingerprint::windows_desktop()
        .to_builder()
        .do_not_track("1")
        .build()
        .expect("explicit dnt");
    let win = NavigatorPropsProvider
        .script(&ctx_for(&explicit))
        .expect("explicit window script");
    let worker = NavigatorPropsProvider
        .worker_script(&ctx_for(&explicit))
        .expect("explicit worker script");
    assert!(win.contains("sb.getter(proto, 'doNotTrack', function () { return '1'; })"));
    assert!(worker.contains("sb.getter(proto, 'doNotTrack', function () { return '1'; })"));
}

#[test]
fn worker_scripts_cover_gpu_canvas_locale_connection_storage_cdp_and_api_presence_without_dom() {
    let win_chrome = Fingerprint::randomized(OsType::Windows, 21)
        .to_builder()
        .native_spoofing(false)
        .global_privacy_control(true)
        .do_not_track("1")
        .build()
        .expect("windows chrome");
    let linux_amd = Fingerprint::builder()
        .os_type(OsType::Linux)
        .webgl((
            "Google Inc. (AMD)",
            "ANGLE (AMD, AMD Radeon RX 7900 XT, OpenGL 4.6)",
        ))
        .build()
        .expect("linux amd");
    let firefox = Fingerprint::firefox_desktop();
    let safari = Fingerprint::safari_macos();
    let ios = Fingerprint::ios_mobile_safari();
    let android = Fingerprint::android_mobile();

    for fp in [&win_chrome, &linux_amd, &firefox, &safari, &ios, &android] {
        for provider in all() {
            if !provider.applies(fp) {
                continue;
            }
            let Some(ws) = provider.worker_script(&ctx_for(fp)) else {
                continue;
            };
            assert!(
                !ws.contains("window.") && !ws.contains("document."),
                "worker_script for {} leaked DOM global:\n{ws}",
                provider.name()
            );
            assert!(
                !ws.contains("HTMLCanvasElement") && !ws.contains("Document.prototype"),
                "worker_script for {} leaked DOM constructor:\n{ws}",
                provider.name()
            );
        }
    }

    // WebGPU worker parity matches Window including Linux non-Intel adapterless policy.
    let win_gpu = WebGpuProvider
        .worker_script(&ctx_for(&win_chrome))
        .expect("win webgpu worker");
    assert_eq!(
        Some(win_gpu.as_str()),
        WebGpuProvider.script(&ctx_for(&win_chrome)).as_deref()
    );
    let linux_gpu = WebGpuProvider
        .worker_script(&ctx_for(&linux_amd))
        .expect("linux webgpu worker");
    assert!(linux_gpu.contains("const adapterless = true;"));

    // OffscreenCanvas, Localization, Connection, StorageQuota, CDP markers, Permissions, ApiPresence.
    let canvas_w = CanvasNoiseProvider
        .worker_script(&ctx_for(&win_chrome))
        .expect("canvas worker");
    assert!(canvas_w.contains("OffscreenCanvasRenderingContext2D"));
    assert!(canvas_w.contains("OffscreenCanvas.prototype.convertToBlob"));

    let locale_w = LocalizationProvider
        .worker_script(&ctx_for(&win_chrome))
        .expect("locale worker");
    assert!(locale_w.contains("WorkerNavigator.prototype"));
    assert!(locale_w.contains("Intl[name]"));

    let storage_w = StorageQuotaProvider
        .worker_script(&ctx_for(&win_chrome))
        .expect("storage worker");
    assert!(storage_w.contains("StorageManager.prototype.estimate"));
    assert!(storage_w.contains("StorageManager.prototype.persisted"));

    let cdp_w = CdpMarkerProvider
        .worker_script(&ctx_for(&win_chrome))
        .expect("cdp worker");
    assert!(cdp_w.contains("Error.prototype") && cdp_w.contains("globalThis"));

    let perm_w = PermissionsProvider
        .worker_script(&ctx_for(&win_chrome))
        .expect("permissions worker");
    assert!(perm_w.contains("Permissions.prototype.query"));

    let android_api_w = ApiPresenceProvider
        .worker_script(&ctx_for(&android))
        .expect("android api presence worker");
    assert!(android_api_w.contains("'hid'") && android_api_w.contains("'windowControlsOverlay'"));

    let ff_conn_w = ConnectionProvider
        .worker_script(&ctx_for(&firefox))
        .expect("firefox connection worker");
    assert!(ff_conn_w.contains("delete proto.connection"));

    let ff_nav_w = NavigatorPropsProvider
        .worker_script(&ctx_for(&firefox))
        .expect("firefox navigator worker");
    for api in [
        "'usb'",
        "'hid'",
        "'serial'",
        "'bluetooth'",
        "'deviceMemory'",
        "'userAgentData'",
        "'connection'",
    ] {
        assert!(
            ff_nav_w.contains(api),
            "firefox worker missing Blink cleanup {api}"
        );
    }
}

#[test]
fn iframe_provider_and_mdn_navigator_matrix_cover_all_browsers_and_platforms() {
    let chrome = Fingerprint::windows_desktop();
    let edge = Fingerprint::edge_desktop();
    let brave = Fingerprint::brave_desktop();
    let android = Fingerprint::android_mobile();
    let firefox = Fingerprint::firefox_desktop();
    let ff_android = Fingerprint::firefox_android();
    let safari = Fingerprint::safari_macos();
    let ios = Fingerprint::ios_mobile_safari();

    for fp in [&chrome, &firefox, &safari, &ios] {
        assert!(IframeProvider.applies(fp));
        let js = IframeProvider
            .script(&ctx_for(fp))
            .expect("iframe provider emits script");
        assert!(js.contains("WeakSet"));
        assert!(js.contains("'contentWindow'"));
        assert!(js.contains("'contentDocument'"));
        if fp.browser_type().is_chromium() && fp.os_type() != OsType::Ios {
            assert!(!js.contains("delete win.chrome"));
            assert!(js.contains("'deviceMemory'"));
        } else {
            assert!(js.contains("delete win.chrome"));
        }
    }

    // MDN Navigator matrix assertions.
    let chrome_nav = NavigatorPropsProvider
        .script(&ctx_for(&chrome))
        .expect("chrome nav");
    assert!(chrome_nav.contains("delete proto.brave"));
    assert!(chrome_nav.contains("delete proto.oscpu"));
    assert!(chrome_nav.contains("delete proto.buildID"));
    assert!(chrome_nav.contains("delete proto.standalone"));
    assert!(chrome_nav.contains("delete proto.audioSession"));
    assert!(chrome_nav.contains("'userActivation'"));
    assert!(chrome_nav.contains("'clipboard'"));
    assert!(chrome_nav.contains("requestMediaKeySystemAccess"));
    assert!(!chrome_nav.contains("delete proto.vibrate"));
    assert!(!chrome_nav.contains("delete proto.requestMIDIAccess"));
    assert!(!chrome_nav.contains("delete proto.registerProtocolHandler"));

    let edge_nav = NavigatorPropsProvider
        .script(&ctx_for(&edge))
        .expect("edge nav");
    assert!(edge_nav.contains("(!true && ks.indexOf('playready') !== -1)"));
    assert!(edge_nav.contains("delete proto.brave"));

    let brave_nav = NavigatorPropsProvider
        .script(&ctx_for(&brave))
        .expect("brave nav");
    assert!(!brave_nav.contains("delete proto.brave"));
    assert!(brave_nav.contains("isBrave"));

    let android_nav = NavigatorPropsProvider
        .script(&ctx_for(&android))
        .expect("android nav");
    assert!(android_nav.contains("delete proto.registerProtocolHandler"));
    assert!(android_nav.contains("delete proto.setAppBadge"));
    assert!(android_nav.contains("delete proto.clearAppBadge"));
    assert!(!android_nav.contains("delete proto.vibrate"));

    let ff_nav = NavigatorPropsProvider
        .script(&ctx_for(&firefox))
        .expect("firefox nav");
    assert!(ff_nav.contains("delete proto.vibrate"));
    assert!(ff_nav.contains("delete window.safari"));
    assert!(!ff_nav.contains("delete proto.requestMIDIAccess"));

    let ff_android_nav = NavigatorPropsProvider
        .script(&ctx_for(&ff_android))
        .expect("firefox android nav");
    assert!(!ff_android_nav.contains("delete proto.vibrate"));
    assert!(ff_android_nav.contains("delete proto.requestMIDIAccess"));
    assert!(ff_android_nav.contains("delete proto.registerProtocolHandler"));

    let safari_nav = NavigatorPropsProvider
        .script(&ctx_for(&safari))
        .expect("safari nav");
    assert!(safari_nav.contains("delete proto.vibrate"));
    assert!(safari_nav.contains("delete proto.requestMIDIAccess"));
    assert!(safari_nav.contains("delete proto.registerProtocolHandler"));
    assert!(safari_nav.contains("delete proto.standalone"));
    assert!(safari_nav.contains("(true && (ks.indexOf('widevine') !== -1"));

    let ios_nav = NavigatorPropsProvider
        .script(&ctx_for(&ios))
        .expect("ios nav");
    assert!(ios_nav.contains("delete proto.vibrate"));
    assert!(ios_nav.contains("delete proto.requestMIDIAccess"));
    assert!(ios_nav.contains("delete proto.registerProtocolHandler"));
    assert!(ios_nav.contains("sb.getter(proto, 'standalone', function () { return false; })"));

    // Desktop PluginsProvider includes Symbol.iterator on PluginArray and MimeTypeArray.
    let chrome_plugins = PluginsProvider
        .script(&ctx_for(&chrome))
        .expect("chrome plugins");
    assert_eq!(chrome_plugins.matches("[Symbol.iterator]:").count(), 2);

    // ScreenOrientation checks screen dimensions before falling back to window dimensions.
    let geom = WindowGeometryProvider
        .script(&ctx_for(&android))
        .expect("android geometry");
    assert!(geom.contains("screen.width") && geom.contains("screen.height"));
}

#[test]
fn global_privacy_control_and_native_only_surfaces_respect_policy_and_mobile_cleanup() {
    let gpc_true = windows_with(|b| b.global_privacy_control(true));
    let nav_true = NavigatorPropsProvider
        .script(&ctx_for(&gpc_true))
        .expect("navigator script");
    assert!(
        nav_true.contains("'globalPrivacyControl', function () { return true; }"),
        "explicit global_privacy_control(true) must emit true"
    );

    let gpc_false = windows_with(|b| b.global_privacy_control(false));
    let nav_false = NavigatorPropsProvider
        .script(&ctx_for(&gpc_false))
        .expect("navigator script");
    assert!(
        nav_false.contains("'globalPrivacyControl', function () { return false; }"),
        "explicit global_privacy_control(false) must emit false"
    );

    let brave = Fingerprint::brave_desktop();
    let brave_nav = NavigatorPropsProvider
        .script(&ctx_for(&brave))
        .expect("brave navigator script");
    assert!(
        brave_nav.contains("'globalPrivacyControl', function () { return true; }"),
        "Brave natural persona should default globalPrivacyControl to true"
    );

    let native_win = windows_with(|b| b.policy(StealthPolicy::native_only()));
    let native_nav = NavigatorPropsProvider
        .script(&ctx_for(&native_win))
        .expect("native navigator script");
    for redundant in [
        "'appCodeName'",
        "'appName'",
        "'product'",
        "'vendorSub'",
        "'cookieEnabled'",
        "'onLine'",
        "'javaEnabled'",
        "'globalPrivacyControl'",
    ] {
        assert!(
            !native_nav.contains(redundant),
            "native_only Chromium desktop must skip redundant {redundant} getter"
        );
    }

    let native_win_gpc = windows_with(|b| {
        b.policy(StealthPolicy::native_only())
            .global_privacy_control(true)
    });
    let native_gpc_nav = NavigatorPropsProvider
        .script(&ctx_for(&native_win_gpc))
        .expect("native gpc navigator script");
    assert!(!native_gpc_nav.contains("'appCodeName'"));
    assert!(
        native_gpc_nav.contains("'globalPrivacyControl', function () { return true; }"),
        "native_only must still emit explicitly configured globalPrivacyControl"
    );

    let native_android = built(
        Fingerprint::android_mobile()
            .to_builder()
            .fonts(Spoof::Natural)
            .policy(StealthPolicy::native_only()),
    );
    let native_android_nav = NavigatorPropsProvider
        .script(&ctx_for(&native_android))
        .expect("native android navigator script");
    assert!(!native_android_nav.contains("'appCodeName'"));
    assert!(
        native_android_nav.contains("delete window.queryLocalFonts"),
        "mobile Chromium must delete window.queryLocalFonts even when fonts is Natural"
    );
}
