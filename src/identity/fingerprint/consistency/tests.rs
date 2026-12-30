use serde_json::json;

use super::environment::APIS;
use super::*;
use crate::identity::capture::CapturedFingerprint;
use crate::identity::fingerprint::{BrowserType, OsType};

/// MDN's browser compatibility data (`api/Navigator.json`, read 2026-11-10)
/// for `Navigator.share` in Chrome: `[{ "version_added": "128" },
/// { "version_added": "89", "version_removed": "128", "notes": "Only
/// supported on ChromeOS and Windows" }]`. From 128 on it is on every
/// desktop, Linux included, so the table does not say it is missing there
/// (the inventory note's expectation of the opposite is not in the data).
#[test]
fn web_share_is_on_every_desktop_chrome_since_128() {
    use BrowserType::Chromium;

    for os in [
        OsType::Windows,
        OsType::Macos,
        OsType::Linux,
        OsType::Android,
    ] {
        assert_eq!(
            api_expected(Chromium, os, Some(157), "share"),
            Some(true),
            "{os:?}"
        );
    }
    assert_eq!(
        api_expected(BrowserType::Firefox, OsType::Linux, None, "share"),
        Some(false)
    );
}

#[test]
fn the_api_table_is_what_the_provider_reads() {
    assert_eq!(
        api_expected(BrowserType::Chromium, OsType::Android, Some(157), "hid"),
        Some(false)
    );
    assert_eq!(
        api_expected(
            BrowserType::Chromium,
            OsType::Windows,
            Some(157),
            "barcodeDetector"
        ),
        Some(false)
    );
    assert!(APIS.iter().any(|(key, _)| *key == "barcodeDetector"));
}

/// A Windows preset applied in JavaScript alone to a headless Chrome on a
/// Mac: every surface the settings reach says Windows, every other one
/// says Mac. Written by hand from a real capture of each half.
const WINDOWS_ON_MAC: &str =
    include_str!("../../../../tests/fixtures/fingerprint/probe_chrome_windows_on_mac.json");
/// A Chrome on a Mac that agrees with itself.
const CHROME_MACOS: &str =
    include_str!("../../../../tests/fixtures/fingerprint/probe_chrome_macos.json");
const ANDROID_UA: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";

fn probe() -> Value {
    serde_json::from_str(WINDOWS_ON_MAC).expect("valid test JSON deserializes")
}

fn found(raw: &Value) -> Vec<Contradiction> {
    CapturedFingerprint::from_probe(raw, "2026-11-06T12:00:00Z")
        .expect("probe payload parses")
        .contradictions()
}

fn rules(raw: &Value) -> Vec<&'static str> {
    found(raw).into_iter().map(|c| c.rule).collect()
}

/// Sets the reading at the dotted `path` of a raw probe.
fn set(raw: &mut Value, path: &str, value: Value) {
    let mut current = raw;
    let mut parts = path.split('.').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            current[part] = value;
            return;
        }
        current = &mut current[part];
    }
}

fn without(raw: &mut Value, keys: &[&str]) {
    let object = raw.as_object_mut().expect("expected mutable JSON object");
    for key in keys {
        object.remove(*key);
    }
}

/// The Windows persona, made a phone: the user agent, the platform and the
/// Client Hints all say Android, every other reading stays the desktop's.
fn android_persona(raw: &mut Value) {
    set(raw, "navigator.userAgent", json!(ANDROID_UA));
    set(
        raw,
        "navigator.appVersion",
        json!(ANDROID_UA.trim_start_matches("Mozilla/")),
    );
    set(raw, "navigator.platform", json!("Linux armv8l"));
    set(raw, "navigator.maxTouchPoints", json!(5));
    set(raw, "userAgentData.platform", json!("Android"));
    set(raw, "userAgentData.mobile", json!(true));
    set(raw, "userAgentData.architecture", json!(""));
    set(raw, "userAgentData.bitness", json!(""));
    set(raw, "userAgentData.formFactors", json!(["Mobile"]));
}

#[test]
fn a_windows_persona_on_a_mac_is_given_away_by_the_surfaces_the_settings_do_not_reach() {
    let found = found(&probe());
    let rules: Vec<&str> = found.iter().map(|c| c.rule).collect();

    for expected in [
        "webgpu_vs_webgl",
        "webgpu_vs_os",
        "worker_vs_window",
        "fonts_vs_os",
        "api_present_vs_persona",
        "voices_vs_os",
        "color_gamut_vs_os",
        "battery_shape",
    ] {
        assert!(
            rules.contains(&expected),
            "{expected} is missing from {rules:?}"
        );
    }
    for unexpected in [
        "frame_vs_window",
        "platform_vs_user_agent",
        "client_hints_vs_user_agent",
        "intl_vs_language",
        "language_vs_languages",
        "offset_vs_zone",
        "codecs_disagree",
        "codecs_vs_browser",
        "media_pointer_vs_device",
        "media_query_lie",
        "plugins_vs_device",
        "pdf_viewer_vs_plugins",
        "touch_vs_device",
        "engine_vs_user_agent",
        "vendor_vs_user_agent",
        "keyboard_vs_locale",
        "no_taskbar",
        "viewport_is_screen",
        "window_vs_screen",
        "headless_screen",
        "storage_quota_vs_device",
        "webgl_vs_os",
    ] {
        assert!(
            !rules.contains(&unexpected),
            "{unexpected} fired on surfaces that agree: {found:#?}"
        );
    }
}

#[test]
fn the_battery_of_a_preset_is_not_a_battery_shape() {
    let battery = crate::identity::fingerprint::BatteryProfile::default();
    let mut raw = probe();
    set(&mut raw, "battery.level", json!(battery.level));
    set(&mut raw, "battery.charging", json!(battery.charging));
    set(
        &mut raw,
        "battery.chargingTime",
        json!(battery.charging_time),
    );

    assert!(!rules(&raw).contains(&"battery_shape"), "{:?}", rules(&raw));

    set(&mut raw, "battery.level", json!(0.94));
    assert!(rules(&raw).contains(&"battery_shape"));
}

#[test]

fn a_renderer_of_a_phone_gpu_is_mobile() {
    for phone in ["Adreno (TM) 740", "Mali-G715", "PowerVR Rogue GE8320"] {
        assert!(is_mobile_gpu(phone), "{phone}");
    }
    for desktop in [
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
        "",
    ] {
        assert!(!is_mobile_gpu(desktop), "{desktop}");
    }
}

#[test]

fn the_loudest_contradiction_comes_first_and_names_both_surfaces() {
    let found = found(&probe());

    let first = &found[0];
    assert_eq!(first.rule, "webgpu_vs_webgl");
    assert_eq!(first.severity, Severity::High);
    assert_eq!(first.surfaces, ["webgl.renderer", "webgpu.vendor"]);
    assert_eq!(first.values[1], json!("apple"));
    assert!(
        found
            .windows(2)
            .all(|pair| pair[0].severity >= pair[1].severity),
        "loudest first: {found:#?}"
    );
    let worker = found
        .iter()
        .filter(|c| c.rule == "worker_vs_window")
        .count();
    assert_eq!(
        worker, 3,
        "the cores, the WebGL vendor and the WebGL renderer: {found:#?}"
    );
    let text = first.to_string();
    assert!(
        text.starts_with("webgpu_vs_webgl (high): webgl.renderer is "),
        "{text}"
    );
    assert!(text.contains("but webgpu.vendor is \"apple\": "), "{text}");
}

#[test]
fn a_contradiction_serializes_with_its_rule_severity_surfaces_and_values() {
    let first = serde_json::to_value(&found(&probe())[0]).expect("value serializes to JSON value");

    assert_eq!(first["rule"], "webgpu_vs_webgl");
    assert_eq!(first["severity"], "high");
    assert_eq!(
        first["surfaces"],
        json!(["webgl.renderer", "webgpu.vendor"])
    );
    assert!(
        first["values"][0]
            .as_str()
            .expect("expected string value")
            .contains("NVIDIA")
    );
    assert!(first["persona"].is_string() && first["reason"].is_string());
}

#[test]
fn a_browser_that_agrees_with_itself_has_no_contradictions() {
    let raw: Value = serde_json::from_str(CHROME_MACOS).expect("valid test JSON deserializes");

    assert_eq!(found(&raw), Vec::new());
}

#[test]
fn a_rule_whose_readings_the_capture_lacks_says_nothing() {
    let mut raw = probe();
    without(
        &mut raw,
        &[
            "webgpu",
            "worker",
            "fonts",
            "features",
            "speech",
            "battery",
            "mediaFeatures",
            "cssMedia",
        ],
    );

    assert_eq!(found(&raw), Vec::new(), "the surfaces that are left agree");
}

#[test]
fn a_phone_persona_on_a_desktop_shows_a_fine_pointer_plugins_and_no_touch() {
    let mut raw = probe();
    android_persona(&mut raw);

    let found = found(&raw);
    let rules: Vec<&str> = found.iter().map(|c| c.rule).collect();
    for expected in [
        "media_pointer_vs_device",
        "plugins_vs_device",
        "touch_vs_device",
        "pixel_ratio_vs_device",
        "api_present_vs_persona",
        "webgl_vs_os",
    ] {
        assert!(
            rules.contains(&expected),
            "{expected} is missing from {rules:?}"
        );
    }
    let pointer = found
        .iter()
        .find(|c| c.rule == "media_pointer_vs_device")
        .expect("expected matching item");
    assert_eq!(pointer.surfaces[1], "matchMedia ((pointer))");
    assert_eq!(pointer.values[1], json!("fine"));
    assert!(
        !rules.contains(&"client_hints_vs_user_agent"),
        "the hints were made to agree: {found:#?}"
    );
}

/// The readings that make one rule fire, rule by rule.
fn cases() -> Vec<(&'static str, Vec<(&'static str, Value)>)> {
    vec![
        ("intl_vs_language", vec![("intl.locale", json!("de-DE"))]),
        (
            "intl_vs_language",
            vec![("intl.locales.NumberFormat", json!("fr-FR"))],
        ),
        (
            "language_vs_languages",
            vec![("navigator.languages", json!(["fr-FR", "en-US"]))],
        ),
        (
            "offset_vs_zone",
            vec![("intl.januaryOffsetMinutes", json!(0))],
        ),
        (
            "media_query_lie",
            vec![("cssMedia.pointer", json!("coarse"))],
        ),
        (
            "codecs_disagree",
            vec![("codecs.isTypeSupported.h264", json!(false))],
        ),
        (
            "codecs_disagree",
            vec![("codecs.decodingInfo.vp9.supported", json!(false))],
        ),
        (
            "headless_screen",
            vec![("screen.width", json!(800)), ("screen.height", json!(600))],
        ),
        ("window_vs_screen", vec![("window.outerWidth", json!(2560))]),
        ("window_vs_screen", vec![("window.innerWidth", json!(1921))]),
        ("no_taskbar", vec![("screen.availHeight", json!(1080))]),
        (
            "viewport_is_screen",
            vec![("window.innerHeight", json!(1080))],
        ),
        (
            "frame_vs_window",
            vec![("frame.hardwareConcurrency", json!(10))],
        ),
        ("frame_vs_window", vec![("frame.chrome", json!(false))]),
        ("engine_vs_user_agent", vec![("engine.etsl", json!(37))]),
        (
            "vendor_vs_user_agent",
            vec![("navigator.vendor", json!(""))],
        ),
        (
            "product_sub_vs_user_agent",
            vec![("navigator.productSub", json!("20100101"))],
        ),
        (
            "platform_vs_user_agent",
            vec![("navigator.platform", json!("MacIntel"))],
        ),
        (
            "client_hints_vs_user_agent",
            vec![("userAgentData.platform", json!("macOS"))],
        ),
        (
            "client_hints_vs_user_agent",
            vec![("userAgentData.uaFullVersion", json!("154.0.7000.1"))],
        ),
        (
            "pdf_viewer_vs_plugins",
            vec![("navigator.pluginsLength", json!(0))],
        ),
        (
            "keyboard_vs_locale",
            vec![
                ("navigator.language", json!("de-DE")),
                ("navigator.languages", json!(["de-DE", "de"])),
            ],
        ),
        (
            "storage_quota_vs_device",
            vec![("storage.quota", json!(120_000_000))],
        ),
        (
            "forced_colors_vs_os",
            vec![
                ("mediaFeatures.forced-colors", json!("active")),
                ("cssMedia.forced-colors", json!("active")),
                (
                    "navigator.userAgent",
                    json!(
                        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                    ),
                ),
                ("navigator.platform", json!("Linux x86_64")),
                ("userAgentData.platform", json!("Linux")),
            ],
        ),
        (
            "touch_vs_device",
            vec![("features.onTouchStart", json!(true))],
        ),
        (
            "webgl_extensions_vs_renderer",
            vec![
                ("webgl.unmaskedVendor", json!("Qualcomm")),
                ("webgl.unmaskedRenderer", json!("Adreno (TM) 740")),
                ("webgl_extensions", json!(["WEBGL_compressed_texture_s3tc"])),
            ],
        ),
        (
            "api_present_vs_persona",
            vec![("features.contacts", json!(true))],
        ),
        (
            "api_missing_vs_persona",
            vec![("features.hid", json!(false))],
        ),
        ("webdriver", vec![("navigator.webdriver", json!(true))]),
        (
            "brand_vs_client_hints",
            vec![(
                "navigator.userAgent",
                json!(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                     (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0"
                ),
            )],
        ),
        (
            "speech_voices_vs_os",
            vec![(
                "speech.voices",
                json!([
                    {
                        "name": "espeak-ng en-US",
                        "lang": "en-US",
                        "default": true,
                        "localService": true,
                        "voiceURI": "espeak"
                    }
                ]),
            )],
        ),
    ]
}

#[test]
fn each_rule_fires_on_the_reading_it_watches() {
    for (rule, changes) in cases() {
        let mut raw = probe();
        let described = format!("{changes:?}");
        for (path, value) in changes {
            set(&mut raw, path, value);
        }
        let rules = rules(&raw);
        assert!(
            rules.contains(&rule),
            "{rule} did not fire on {described}: {rules:?}"
        );
    }
}

/// The Windows persona's probe, made an iPhone's Safari.
fn safari_persona(raw: &mut Value) {
    set(
        raw,
        "navigator.userAgent",
        json!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
        ),
    );
    set(raw, "navigator.platform", json!("iPhone"));
    set(raw, "navigator.vendor", json!("Apple Computer, Inc."));
    without(raw, &["userAgentData"]);
}

#[test]
fn every_rule_fires_somewhere_and_every_name_is_listed() {
    let mut fired: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    let mut phone = probe();
    android_persona(&mut phone);
    let mut safari = probe();
    safari_persona(&mut safari);
    for raw in [probe(), phone, safari] {
        fired.extend(rules(&raw));
    }
    for (_, changes) in cases() {
        let mut raw = probe();
        for (path, value) in changes {
            set(&mut raw, path, value);
        }
        fired.extend(rules(&raw));
    }

    let listed: std::collections::BTreeSet<&'static str> =
        Contradiction::RULES.iter().copied().collect();
    assert_eq!(
        listed.len(),
        Contradiction::RULES.len(),
        "a rule is listed twice: {:?}",
        Contradiction::RULES
    );
    let unlisted: Vec<_> = fired.difference(&listed).collect();
    let silent: Vec<_> = listed.difference(&fired).collect();
    assert!(
        unlisted.is_empty() && silent.is_empty(),
        "fired but not listed: {unlisted:?}; listed but never fired by these readings: {silent:?}"
    );
}

#[test]
fn the_api_rule_is_two_one_for_what_is_there_and_one_for_what_is_missing() {
    let mut phone = probe();
    android_persona(&mut phone);

    let found = found(&phone);
    let present = found
        .iter()
        .find(|c| c.rule == "api_present_vs_persona")
        .expect("navigator.hid is there on an Android persona");
    assert_eq!(present.surfaces[1], "navigator.hid");
    assert_eq!(present.values[1], json!(true));
    let missing = found
        .iter()
        .find(|c| c.rule == "api_missing_vs_persona")
        .expect("navigator.contacts is missing on an Android persona");
    assert_eq!(missing.surfaces[1], "navigator.contacts");
    assert_eq!(missing.values[1], json!(false));
    assert!(
        found.iter().all(|c| c.rule != "api_presence_vs_persona"),
        "the old name is gone: {found:#?}"
    );
}

#[test]
fn a_webgl_renderer_from_another_system_than_the_user_agent_is_a_contradiction() {
    let mut raw = probe();
    set(
        &mut raw,
        "webgl.unmaskedRenderer",
        json!("ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"),
    );
    set(
        &mut raw,
        "webgl.unmaskedVendor",
        json!("Google Inc. (Apple)"),
    );

    let found = found(&raw);
    let gpu = found
        .iter()
        .find(|c| c.rule == "webgl_vs_os")
        .expect("expected matching item");
    assert_eq!(gpu.surfaces[0], "navigator.userAgent");
    assert!(gpu.reason.contains("Windows"), "{gpu}");
    assert!(
        !found.iter().any(|c| c.rule == "webgpu_vs_webgl"),
        "WebGL and WebGPU now name the same maker: {found:#?}"
    );
}

#[test]
fn a_safari_persona_that_plays_ogg_and_prints_eval_like_v8_claims_another_engine() {
    let mut raw = probe();
    set(
        &mut raw,
        "navigator.userAgent",
        json!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
        ),
    );
    set(&mut raw, "navigator.platform", json!("iPhone"));
    set(&mut raw, "navigator.vendor", json!("Apple Computer, Inc."));
    without(&mut raw, &["userAgentData"]);

    let rules = rules(&raw);
    for expected in ["codecs_vs_browser", "engine_vs_user_agent"] {
        assert!(
            rules.contains(&expected),
            "{expected} is missing from {rules:?}"
        );
    }
}

#[test]
fn webdriver_globals_and_brand_client_hints_and_speech_voices_are_audited() {
    let mut raw = probe();
    set(
        &mut raw,
        "automationGlobals",
        json!(["$cdc_asdjflasutopfhvcZLmcfl_", "__webdriver_evaluate"]),
    );
    let wd_found = found(&raw);
    assert!(
        wd_found.iter().any(|c| c.rule == "webdriver"),
        "expected webdriver rule on residual automation globals: {wd_found:#?}"
    );

    let mut opera_mismatch = probe();
    set(
        &mut opera_mismatch,
        "navigator.userAgent",
        json!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 OPR/139.0.0.0"
        ),
    );
    assert!(rules(&opera_mismatch).contains(&"brand_vs_client_hints"));

    let mut safari_google_tts = probe();
    safari_persona(&mut safari_google_tts);
    set(
        &mut safari_google_tts,
        "speech.voices",
        json!([
            {
                "name": "Google US English",
                "lang": "en-US",
                "default": false,
                "localService": false,
                "voiceURI": "Google US English"
            }
        ]),
    );
    assert!(rules(&safari_google_tts).contains(&"speech_voices_vs_os"));
}
