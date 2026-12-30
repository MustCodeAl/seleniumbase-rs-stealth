use serde_json::json;

use super::raw::chromium_accept_language;
use super::*;
use crate::identity::fingerprint::settings::DynamicRange;
use crate::identity::fingerprint::{
    BrowserType, ColorGamut, ColorScheme, Contrast, Dimension, KeyboardLayout, MediaDevices,
    MediaFeatures, OsType, ScreenSize,
};

const CHROME_MACOS: &str =
    include_str!("../../../tests/fixtures/fingerprint/probe_chrome_macos.json");
const FIREFOX_LINUX: &str =
    include_str!("../../../tests/fixtures/fingerprint/probe_firefox_linux.json");
const CHROME_INSECURE: &str =
    include_str!("../../../tests/fixtures/fingerprint/probe_chrome_insecure.json");
const SAFARI_IOS: &str = include_str!("../../../tests/fixtures/fingerprint/probe_safari_ios.json");
/// Recorded by `tests/sb_cdp_capture_chrome.rs` from a headless Chrome 155 on a Mac.
const REAL_HEADLESS: &str =
    include_str!("../../../tests/fixtures/fingerprint/probe_chrome_real_headless.json");

const AT: &str = "2026-10-18T12:00:00Z";
/// A Windows preset applied in JavaScript alone to a headless Chrome on a
/// Mac: every surface the settings reach says Windows, every other one
/// says Mac. Written by hand from a real capture of each half.
const WINDOWS_ON_MAC: &str =
    include_str!("../../../tests/fixtures/fingerprint/probe_chrome_windows_on_mac.json");

#[test]
fn the_consistency_readings_reach_unmapped_under_their_own_keys() {
    let captured = capture(WINDOWS_ON_MAC);

    for key in [
        "webgpu",
        "worker",
        "frame",
        "features",
        "media_features",
        "css_media",
        "codecs",
        "keyboard",
        "storage",
        "fonts_seen",
        "engine",
        "notification_permission",
        "intl_locales",
        "intl_samples",
        "time_zone_offsets",
        "webgl_extensions",
        "webgl_limits",
        "global_privacy_control",
        "screen_is_extended",
    ] {
        assert!(captured.unmapped.contains_key(key), "{key} is missing");
    }
    assert_eq!(captured.unmapped["webgpu"]["vendor"], json!("apple"));
    assert_eq!(
        captured.unmapped["time_zone_offsets"],
        json!({ "january": 300, "july": 240 })
    );
    assert_eq!(
        captured.unmapped["webgl_limits"]["max_texture_size"],
        json!(16384)
    );
    assert_eq!(
        captured.unmapped["webgl_extensions"]
            .as_array()
            .map(Vec::len),
        Some(16)
    );
    assert_eq!(captured.unmapped["global_privacy_control"], json!(false));
    assert_eq!(captured.unmapped["screen_is_extended"], json!(false));
    assert_eq!(
        captured.unmapped["worker"]["hardwareConcurrency"],
        json!(10)
    );
}

#[test]
fn a_reading_without_the_consistency_surfaces_has_none_of_their_keys() {
    let captured = capture(CHROME_MACOS);

    for key in ["webgpu", "worker", "frame", "features", "time_zone_offsets"] {
        assert!(!captured.unmapped.contains_key(key), "{key} is there");
    }
}

#[test]
fn the_capture_time_is_rfc_3339_in_utc_with_whole_seconds() {
    let stamp = timestamp();
    let shape =
        regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$").expect("valid test regex");
    assert!(shape.is_match(&stamp), "{stamp}");
    let parsed: jiff::Timestamp = stamp.parse().expect("jiff reads what the capture wrote");
    assert!(parsed.as_second() > 1_700_000_000, "{stamp}");
}

fn capture(fixture: &str) -> CapturedFingerprint {
    let raw: Value = serde_json::from_str(fixture).expect("the fixture is JSON");
    CapturedFingerprint::from_probe(&raw, AT).expect("the fixture maps")
}

#[test]
fn a_chrome_probe_maps_every_answered_setting_to_a_value() {
    let fp = capture(CHROME_MACOS).fingerprint;

    assert!(
        fp.user_agent()
            .as_str()
            .is_some_and(|ua| ua.contains("Chrome/155"))
    );
    assert_eq!(fp.platform().as_str(), Some("MacIntel"));
    assert_eq!(fp.hardware_concurrency().value(), Some(&8));
    assert_eq!(fp.device_memory().value(), Some(&8.0));
    assert_eq!(fp.max_touch_points().value(), Some(&0));
    assert_eq!(fp.vendor().as_str(), Some("Google Inc."));
    assert_eq!(fp.product_sub().as_str(), Some("20030107"));
    assert_eq!(fp.locale().as_str(), Some("en-US"));
    assert_eq!(fp.languages().as_str(), Some("en-US,en,de"));
    assert_eq!(fp.timezone().as_str(), Some("Europe/Berlin"));
    assert_eq!(fp.screen().value(), Some(&ScreenSize::new(1512, 982)));
    assert_eq!(fp.avail_screen().value(), Some(&ScreenSize::new(1512, 944)));
    assert_eq!(fp.pixel_ratio().value(), Some(&2.0));
    assert_eq!(fp.color_depth().value(), Some(&30));
    let gl = fp.webgl().value().expect("webgl is a value");
    assert_eq!(gl.vendor.as_deref(), Some("Google Inc. (Apple)"));
    assert!(
        gl.renderer
            .as_deref()
            .is_some_and(|r| r.contains("Apple M3 Pro"))
    );
    assert_eq!(
        fp.media_devices().value(),
        Some(&MediaDevices::counts(1, 1, 1))
    );
    assert_eq!(fp.bluetooth().value(), Some(&true));
    assert_eq!(fp.speech_voices().value().map(Vec::len), Some(2));
    let battery = fp.battery().value().expect("battery is a value");
    assert!(battery.charging && (battery.level - 1.0).abs() < f64::EPSILON);
    assert!(
        battery.discharging_time.is_infinite(),
        "a null time is infinite"
    );
    let link = fp.connection().value().expect("connection is a value");
    assert_eq!((link.effective_type.as_str(), link.rtt), ("4g", 50));
}

#[test]
fn client_hints_carry_the_low_and_the_high_entropy_values() {
    let fp = capture(CHROME_MACOS).fingerprint;

    let hints = fp.client_hints().value().expect("client hints are a value");
    assert_eq!(hints.platform, "macOS");
    assert_eq!(hints.platform_version, "27.0.1");
    assert_eq!(hints.architecture, "arm");
    assert_eq!(hints.ua_full_version, "155.0.8059.40");
    assert_eq!(hints.form_factors, ["Desktop"]);
    assert!(!hints.mobile && !hints.wow64);
    assert_eq!(hints.brands.len(), 3);
    assert_eq!(
        hints.full_version_list.last().map(|b| b.version.as_str()),
        Some("155.0.8059.40")
    );
}

#[test]
fn the_persona_and_the_measured_chrome_come_from_the_user_agent() {
    let fp = capture(CHROME_MACOS).fingerprint;

    assert_eq!(fp.os_type(), OsType::Macos);
    assert_eq!(fp.browser_type(), BrowserType::Chromium);
    assert_eq!(
        fp.core_version(),
        Some(155),
        "it must claim the Chrome that was measured"
    );
    assert!(fp.policy().chrome_runtime, "the policy of every preset");
}

#[test]
fn what_a_page_cannot_read_stays_natural() {
    let fp = capture(CHROME_MACOS).fingerprint;

    assert!(fp.geolocation().is_natural());
    assert!(fp.fonts().is_natural());
    assert!(fp.proxy().is_natural());
    assert!(fp.webrtc().is_natural());
    assert!(!fp.is_masked(Dimension::Geolocation));
}

#[test]
fn a_chromium_capture_derives_the_accept_language_header_from_the_list() {
    let fp = capture(CHROME_MACOS).fingerprint;

    assert_eq!(
        fp.accept_languages().as_str(),
        Some("en-US,en;q=0.9,de;q=0.8")
    );
}

#[test]
fn accept_language_quality_values_fall_by_a_tenth_and_stop_at_a_tenth() {
    assert_eq!(
        chromium_accept_language(&["a", "b", "c"]),
        "a,b;q=0.9,c;q=0.8"
    );
    assert_eq!(chromium_accept_language(&[]), "");

    let many: Vec<String> = (0..14).map(|n| format!("l{n}")).collect();
    let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let header = chromium_accept_language(&many_refs);
    assert!(header.ends_with("l13;q=0.1"), "{header}");
    assert!(header.contains("l9;q=0.1,l10;q=0.1"), "{header}");
}

#[test]
fn an_api_the_browser_lacks_is_off_and_a_missing_value_is_left_alone() {
    let fp = capture(FIREFOX_LINUX).fingerprint;

    assert!(fp.client_hints().is_off(), "Firefox has no userAgentData");
    assert!(fp.battery().is_off());
    assert!(fp.connection().is_off());
    assert!(fp.bluetooth().is_off());
    assert!(fp.speech_voices().is_off(), "no voice listed is an answer");
    assert_eq!(
        fp.media_devices().value(),
        Some(&MediaDevices::counts(0, 0, 0))
    );
    assert!(
        fp.device_memory().is_natural(),
        "Firefox has no deviceMemory"
    );
}

#[test]
fn a_firefox_probe_gives_the_firefox_persona_and_its_own_navigator_values() {
    let captured = capture(FIREFOX_LINUX);
    let fp = &captured.fingerprint;

    assert_eq!(fp.browser_type(), BrowserType::Firefox);
    assert_eq!(fp.os_type(), OsType::Linux);
    assert_eq!(fp.core_version(), None, "there is no Chrome major to claim");
    assert_eq!(fp.oscpu().as_str(), Some("Linux x86_64"));
    assert_eq!(fp.build_id().as_str(), Some("20181001000000"));
    assert_eq!(fp.vendor().as_str(), Some(""), "Firefox's vendor is empty");
    assert!(
        fp.accept_languages().is_natural(),
        "Firefox builds its header another way"
    );
    assert_eq!(captured.probe.browser_version.as_deref(), Some("130.0"));
}

#[test]
fn a_safari_probe_gives_the_mobile_safari_persona() {
    let fp = capture(SAFARI_IOS).fingerprint;

    assert_eq!(fp.browser_type(), BrowserType::MobileSafari);
    assert_eq!(fp.os_type(), OsType::Ios);
    assert_eq!(fp.max_touch_points().value(), Some(&5));
    assert!(fp.client_hints().is_off());
    assert!(fp.accept_languages().is_natural());
}

#[test]
fn an_api_that_needs_a_secure_context_is_not_called_absent_in_an_insecure_one() {
    let captured = capture(CHROME_INSECURE);
    let fp = &captured.fingerprint;

    // Their absence says nothing about the browser, so they stay Natural.
    assert!(fp.client_hints().is_natural());
    assert!(fp.media_devices().is_natural());
    assert!(fp.battery().is_natural());
    assert!(fp.bluetooth().is_natural());
    assert!(fp.connection().is_value());
    assert!(fp.speech_voices().is_value());
    let unanswered = captured.unanswered();
    for setting in ["client_hints", "media_devices", "battery", "bluetooth"] {
        assert!(
            unanswered.iter().any(|(name, _)| *name == setting),
            "{setting} should be unanswered: {unanswered:?}"
        );
    }
    assert!(
        unanswered
            .iter()
            .all(|(_, reason)| reason.contains("secure context"))
    );
    assert_eq!(captured.unmapped["secure_context"], json!(false));
}

#[test]
fn the_media_features_reading_becomes_the_setting() {
    let captured = capture(WINDOWS_ON_MAC);

    assert_eq!(
        captured.fingerprint.media_features().value(),
        Some(&MediaFeatures {
            dynamic_range: DynamicRange::High,
            ..MediaFeatures::new(ColorGamut::P3)
        })
    );
    assert!(
        captured.unmapped.contains_key("media_features"),
        "the raw reading stays for the consistency rules"
    );
    assert!(!captured.unmapped.contains_key("unanswered"));
}

#[test]
fn a_dark_reduced_motion_reading_maps_each_feature() {
    let mut raw: Value =
        serde_json::from_str(WINDOWS_ON_MAC).expect("valid test JSON deserializes");
    raw["mediaFeatures"]["prefers-color-scheme"] = json!("dark");
    raw["mediaFeatures"]["prefers-reduced-motion"] = json!("reduce");
    raw["mediaFeatures"]["prefers-contrast"] = json!("more");
    raw["mediaFeatures"]["forced-colors"] = json!("active");

    let captured = CapturedFingerprint::from_probe(&raw, AT).expect("probe payload parses");

    assert_eq!(
        captured.fingerprint.media_features().value(),
        Some(&MediaFeatures {
            color_scheme: ColorScheme::Dark,
            reduced_motion: true,
            contrast: Contrast::More,
            forced_colors: true,
            dynamic_range: DynamicRange::High,
            ..MediaFeatures::new(ColorGamut::P3)
        })
    );
}

#[test]
fn a_partial_media_reading_is_unanswered() {
    let mut raw: Value =
        serde_json::from_str(WINDOWS_ON_MAC).expect("valid test JSON deserializes");
    raw["mediaFeatures"]["prefers-contrast"] = Value::Null;

    let captured = CapturedFingerprint::from_probe(&raw, AT).expect("probe payload parses");

    assert!(captured.fingerprint.media_features().is_natural());
    assert!(
        captured.unmapped["unanswered"]["media_features"].is_string(),
        "{:?}",
        captured.unmapped
    );
}

#[test]
fn a_fingerprint_with_the_captured_media_features_lists_them_as_matched() {
    let claimed = Fingerprint::builder()
        .media_features(MediaFeatures {
            dynamic_range: DynamicRange::High,
            ..MediaFeatures::new(ColorGamut::P3)
        })
        .build()
        .expect("valid fingerprint builds");
    let seen = capture(WINDOWS_ON_MAC).fingerprint;

    let comparison = claimed.compare_to(&seen);

    assert!(
        comparison.matched.contains(&"media_features"),
        "{comparison:?}"
    );
}

#[test]

fn the_keyboard_sample_becomes_the_layout() {
    let mut raw: Value =
        serde_json::from_str(WINDOWS_ON_MAC).expect("valid test JSON deserializes");
    raw["keyboard"]["sample"]["KeyY"] = json!("z");
    raw["keyboard"]["sample"]["KeyZ"] = json!("y");

    let german = CapturedFingerprint::from_probe(&raw, AT).expect("probe payload parses");
    let american = capture(WINDOWS_ON_MAC);

    assert_eq!(
        german.fingerprint.keyboard_layout().value(),
        Some(&KeyboardLayout::Qwertz),
        "the page's own map names the layout, not the locale"
    );
    assert_eq!(
        american.fingerprint.keyboard_layout().value(),
        Some(&KeyboardLayout::Qwerty)
    );
    assert!(!german.unmapped.contains_key("unanswered"));
    assert!(
        german.unmapped.contains_key("keyboard"),
        "the raw reading stays for the consistency rules"
    );
}

#[test]
fn a_keyboard_the_page_could_not_read_is_unanswered() {
    let unreadable =
        json!({ "supported": true, "size": 48, "sample": { "KeyQ": "й", "KeyY": "н" } });
    for (reading, why) in [
        (json!({ "supported": false }), "no navigator.keyboard"),
        (
            json!({ "unknown": "the keyboard map could not be read" }),
            "could not be read",
        ),
        (unreadable, "none of the layouts"),
    ] {
        let mut raw: Value =
            serde_json::from_str(WINDOWS_ON_MAC).expect("valid test JSON deserializes");
        raw["keyboard"] = reading;

        let captured = CapturedFingerprint::from_probe(&raw, AT).expect("probe payload parses");

        let reasons = captured.unanswered();
        let found = reasons
            .iter()
            .find(|(setting, _)| *setting == "keyboard_layout");
        assert!(
            found.is_some_and(|(_, reason)| reason.contains(why)),
            "{why}: {reasons:?}"
        );
    }
}

#[test]

fn the_quota_reading_becomes_the_setting() {
    let captured = capture(WINDOWS_ON_MAC);

    assert_eq!(
        captured.fingerprint.storage_quota().value(),
        Some(&299_977_052_160)
    );
    assert!(!captured.unmapped.contains_key("unanswered"));
    assert!(
        captured.unmapped.contains_key("storage"),
        "the raw reading stays for the consistency rules"
    );
}

#[test]
fn a_storage_the_page_could_not_read_is_unanswered() {
    for (reading, why) in [
        (json!({ "supported": false }), "no navigator.storage"),
        (
            json!({ "unknown": "the storage quota could not be read" }),
            "could not be read",
        ),
        (
            json!({ "supported": true, "quota": null, "usage": 0 }),
            "gave no quota",
        ),
    ] {
        let mut raw: Value =
            serde_json::from_str(WINDOWS_ON_MAC).expect("valid test JSON deserializes");
        raw["storage"] = reading;

        let captured = CapturedFingerprint::from_probe(&raw, AT).expect("probe payload parses");

        assert!(captured.fingerprint.storage_quota().is_natural());
        let reasons = captured.unanswered();
        let found = reasons
            .iter()
            .find(|(setting, _)| *setting == "storage_quota");
        assert!(
            found.is_some_and(|(_, reason)| reason.contains(why)),
            "{why}: {reasons:?}"
        );
    }
}

#[test]

fn the_readings_without_a_setting_are_kept() {
    let unmapped = capture(CHROME_MACOS).unmapped;

    assert_eq!(unmapped["secure_context"], json!(true));
    assert_eq!(unmapped["webdriver"], json!(false));
    assert_eq!(unmapped["plugins_length"], json!(5));
    assert_eq!(unmapped["mime_types_length"], json!(2));
    assert_eq!(unmapped["canvas_hash"], json!("5fa3c2d1"));
    assert_eq!(unmapped["audio_hash"], json!("124.04347527516074"));
    assert_eq!(unmapped["headless_markers"], json!([]));
    assert_eq!(unmapped["window"]["innerWidth"], json!(1440));
    assert_eq!(unmapped["permissions"]["geolocation"], json!("prompt"));
    assert_eq!(unmapped["time_zone_offset_minutes"], json!(-120));
    assert_eq!(unmapped["pixel_depth"], json!(30));
    assert_eq!(unmapped["webgl_info"]["renderer"], json!("WebKit WebGL"));
    assert!(!unmapped.contains_key("errors"), "nothing went wrong");
    assert!(!unmapped.contains_key("unanswered"));
    assert!(!unmapped.contains_key("hardware_concurrency"));
}

#[test]
fn the_record_of_the_capture_names_the_page_the_time_and_the_browser() {
    let captured = capture(CHROME_MACOS);

    assert_eq!(captured.probe.url, "https://example.test/");
    assert_eq!(captured.probe.captured_at, AT);
    assert_eq!(
        captured.probe.browser_version.as_deref(),
        Some("155.0.8059.40")
    );
}

#[test]
fn the_browser_version_falls_back_to_the_user_agent_without_client_hints() {
    let insecure = capture(CHROME_INSECURE);
    let safari = capture(SAFARI_IOS);

    assert_eq!(insecure.probe.browser_version.as_deref(), Some("155.0.0.0"));
    assert_eq!(safari.probe.browser_version.as_deref(), Some("26.0"));
}

#[test]
fn a_captured_chrome_is_coherent() {
    for fixture in [CHROME_MACOS, CHROME_INSECURE, FIREFOX_LINUX, SAFARI_IOS] {
        let report = capture(fixture).fingerprint.validate();

        assert!(report.is_coherent(), "{:?}", report.errors);
    }
    let report = capture(CHROME_MACOS).fingerprint.validate();
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    assert!(report.warnings[0].contains("Europe/Berlin"));
}

#[test]
fn the_readings_recorded_from_a_real_headless_chrome_map_to_a_coherent_fingerprint() {
    let captured = capture(REAL_HEADLESS);
    let fp = &captured.fingerprint;

    assert!(fp.validate().is_coherent(), "{:?}", fp.validate().errors);
    assert_eq!(fp.core_version(), Some(155));
    assert_eq!(fp.os_type(), OsType::Macos);
    assert!(
        fp.user_agent()
            .as_str()
            .is_some_and(|ua| ua.contains("HeadlessChrome/155"))
    );
    assert_eq!(
        captured.probe.browser_version.as_deref(),
        Some("155.0.8059.85")
    );
    let hints = fp.client_hints().value().expect("client hints");
    assert_eq!(hints.brands[0].brand, "Google Chrome");
    assert_eq!(hints.platform_version, "27.0.1");
    let battery = fp.battery().value().expect("battery");
    assert!(!battery.charging && battery.charging_time.is_infinite());
    assert!((battery.discharging_time - 3660.0).abs() < f64::EPSILON);
    assert_eq!(fp.speech_voices().value().map(Vec::len), Some(19));
    assert_eq!(fp.accept_languages().as_str(), Some("en-US,en;q=0.9"));
    // A headless Chrome says so, and is automated.
    assert_eq!(
        captured.unmapped["headless_markers"],
        json!(["user_agent_says_headless", "navigator_webdriver_true"])
    );
    assert_eq!(captured.unmapped["webdriver"], json!(true));
    assert!(
        captured.unanswered().is_empty(),
        "{:?}",
        captured.unanswered()
    );
}

#[test]
fn a_capture_round_trips_through_its_json() {
    let captured = capture(CHROME_MACOS);

    let text = serde_json::to_string(&captured).expect("value serializes to JSON string");
    let back: CapturedFingerprint =
        serde_json::from_str(&text).expect("valid test JSON deserializes");

    assert_eq!(back, captured);
}

#[test]
fn the_fingerprint_of_a_capture_is_the_plain_v2_json() {
    let captured = capture(CHROME_MACOS);

    let text =
        serde_json::to_string(&captured.fingerprint).expect("value serializes to JSON string");
    let back: Fingerprint = serde_json::from_str(&text).expect("valid test JSON deserializes");

    assert_eq!(back, captured.fingerprint);
    assert!(
        !text.contains("\"geolocation\""),
        "natural settings are left out: {text}"
    );
}

#[test]
fn numbers_arrive_as_whole_numbers_or_as_floats() {
    let mut raw: Value = serde_json::from_str(CHROME_MACOS).expect("valid test JSON deserializes");
    raw["navigator"]["hardwareConcurrency"] = json!(8.0);
    raw["screen"]["width"] = json!(1512.0);

    let fp = CapturedFingerprint::from_probe(&raw, AT)
        .expect("probe payload parses")
        .fingerprint;

    assert_eq!(fp.hardware_concurrency().value(), Some(&8));
    assert_eq!(fp.screen().value().map(|s| s.width), Some(1512));
}

#[test]
fn a_reading_that_is_missing_or_nonsense_leaves_its_setting_natural() {
    let mut raw: Value = serde_json::from_str(CHROME_MACOS).expect("valid test JSON deserializes");
    raw["navigator"]["hardwareConcurrency"] = json!(0);
    raw["screen"]["width"] = json!(0);
    raw["screen"]["devicePixelRatio"] = json!(-1);
    raw["navigator"]["deviceMemory"] = Value::Null;
    raw["intl"] = Value::Null;
    raw["battery"] = json!("garbage");

    let captured = CapturedFingerprint::from_probe(&raw, AT).expect("probe payload parses");
    let fp = &captured.fingerprint;

    assert!(fp.hardware_concurrency().is_natural());
    assert!(fp.screen().is_natural());
    assert!(fp.pixel_ratio().is_natural());
    assert!(fp.device_memory().is_natural());
    assert!(fp.timezone().is_natural());
    assert!(fp.battery().is_natural());
    assert!(
        captured
            .unanswered()
            .iter()
            .any(|(name, _)| *name == "battery")
    );
}

#[test]
fn a_script_that_failed_is_an_error_that_says_so() {
    let raw = json!({ "version": 1, "failure": "ReferenceError: boom" });

    let error =
        CapturedFingerprint::from_probe(&raw, AT).expect_err("invalid probe payload is rejected");

    assert!(matches!(
        error.kind(),
        seleniumbase_rs::ErrorKind::Stealth { .. }
    ));
    assert!(
        error.to_string().contains("ReferenceError: boom"),
        "{error}"
    );
}

#[test]
fn readings_of_another_version_are_refused() {
    for raw in [
        json!({ "version": 2 }),
        json!({}),
        json!(null),
        json!({ "version": "1" }),
    ] {
        let error = CapturedFingerprint::from_probe(&raw, AT)
            .expect_err("invalid probe payload is rejected");

        assert!(error.to_string().contains("version"), "{error}");
    }
}

#[test]
fn readings_of_the_wrong_shape_are_refused() {
    let raw = json!({ "version": 1, "navigator": "not an object" });

    let error =
        CapturedFingerprint::from_probe(&raw, AT).expect_err("invalid probe payload is rejected");

    assert!(error.to_string().contains("malformed"), "{error}");
}

#[test]
fn the_cdp_expression_is_an_awaited_async_function() {
    let script = capture_expression();

    assert!(script.starts_with("(async function () {"));
    assert!(script.trim_end().ends_with("})()"));
    assert!(script.contains("getHighEntropyValues"));
}

#[test]
fn the_webdriver_script_calls_back_with_the_readings_or_the_failure() {
    let script = capture_async_script();

    assert!(script.starts_with("var sbrsDone = arguments[arguments.length - 1];"));
    assert!(script.contains(".then(sbrsDone, function (error)"));
    assert!(script.contains("failure: String("));
    assert!(script.contains(&format!("version: {PROBE_VERSION}")));
}

#[test]
fn the_script_asks_for_no_permission_and_writes_nothing() {
    let script = CAPTURE_JS;

    for forbidden in [
        "requestPermission",
        "getUserMedia",
        "getCurrentPosition",
        "requestDevice",
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "fetch(",
        "XMLHttpRequest",
        "innerHTML",
    ] {
        assert!(!script.contains(forbidden), "the script uses {forbidden}");
    }

    let appended = script.matches("appendChild(").count();
    assert_eq!(appended, 3, "the script appends {appended} nodes");
    assert_eq!(
        script.matches(".remove();").count(),
        appended,
        "every node the script appends is removed in a finally block"
    );
}
