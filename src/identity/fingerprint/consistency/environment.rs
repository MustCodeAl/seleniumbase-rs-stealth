use serde_json::{Map, Value, json};

use super::common::{Findings, Persona, Severity, at, flag, number, text};
use crate::identity::fingerprint::{BrowserType, Fingerprint, KeyboardLayout, OsType};

/// Fonts that ship with one system and no other.
const OS_FONTS: [(OsType, &[&str]); 4] = [
    (
        OsType::Windows,
        &[
            "Segoe UI",
            "Calibri",
            "Cambria",
            "Consolas",
            "Tahoma",
            "Microsoft Sans Serif",
        ],
    ),
    (
        OsType::Macos,
        &[
            "Helvetica Neue",
            "Menlo",
            "Monaco",
            "Geneva",
            "Lucida Grande",
            "Avenir Next",
        ],
    ),
    (
        OsType::Linux,
        &["DejaVu Sans", "Liberation Sans", "Ubuntu", "Cantarell"],
    ),
    (OsType::Android, &["Roboto", "Droid Sans"]),
];

pub(super) fn fonts(persona: &Persona, readings: &Map<String, Value>, findings: &mut Findings) {
    let Some(present) = at(readings, "fonts_seen.present").and_then(Value::as_array) else {
        return;
    };
    let present: Vec<&str> = present.iter().filter_map(Value::as_str).collect();
    let count = |os: OsType| {
        OS_FONTS
            .iter()
            .find(|(system, _)| *system == os)
            .map_or(0, |(_, fonts)| {
                fonts.iter().filter(|font| present.contains(font)).count()
            })
    };
    // Map iOS onto macOS because both Apple platforms share the same system font catalog.
    let own = match persona.os {
        OsType::Ios => OsType::Macos,
        other => other,
    };
    if count(own) > 0 {
        return;
    }
    for (other, fonts) in OS_FONTS {
        if other == own || count(other) < 2 {
            continue;
        }
        let seen: Vec<&str> = fonts
            .iter()
            .copied()
            .filter(|font| present.contains(font))
            .collect();
        findings.push(
            "fonts_vs_os",
            Severity::Medium,
            ["navigator.userAgent", "fonts measured in the page"],
            [json!(persona.user_agent), json!(seen)],
            "the system fonts a page can measure are the operating system's",
            format!(
                "fonts of {other:?} are installed and none of {}'s is",
                persona.os_name()
            ),
        );
    }
}

/// Whether an API is there on a persona: `Some(true)` it must be, `Some(false)`
/// it never is, `None` it depends (a flag, a version, a device).
///
/// From MDN's browser compatibility data (read 2026-11-06) for Chrome 128 and
/// later, Safari on iOS and desktop Firefox.
pub(crate) fn api_expected(
    browser: BrowserType,
    os: OsType,
    chrome_major: Option<u32>,
    api: &str,
) -> Option<bool> {
    use BrowserType::{Chromium, Firefox, MobileSafari, Safari};
    use OsType::{Android, Ios, Linux, Macos, Windows};
    const ANDROID_CHROME_SERIAL_MIN_MAJOR: u32 = 148;

    match (api, browser, os) {
        (
            "chrome" | "userAgentData" | "deviceMemory" | "getBattery" | "connection",
            Chromium,
            _,
        ) => Some(true),
        ("chrome" | "userAgentData" | "deviceMemory" | "getBattery" | "connection", _, _) => {
            Some(false)
        }
        ("oscpu", Firefox, _) => Some(true),
        ("oscpu", _, _) => Some(false),
        ("applePaySession" | "safari", Safari | MobileSafari, _) => Some(true),
        ("audioSession", MobileSafari, _) => Some(true),
        ("applePaySession" | "audioSession" | "safari", _, _) => Some(false),
        ("keyboard", Chromium, _) => Some(true),
        ("keyboard", _, _) => Some(false),
        ("bluetooth", Chromium, _) => Some(true),
        ("bluetooth", _, _) => Some(false),
        ("usb" | "xr", Chromium, _) => Some(true),
        ("usb" | "xr", _, _) => Some(false),
        (
            "hid" | "windowControlsOverlay" | "eyeDropper" | "documentPictureInPicture",
            Chromium,
            Android,
        ) => Some(false),
        ("hid" | "windowControlsOverlay" | "documentPictureInPicture", Chromium, _) => Some(true),
        // Unknown on Linux because EyeDropper is exposed on X11 but absent on Wayland.
        ("eyeDropper", Chromium, Linux) => None,
        ("eyeDropper", Chromium, _) => Some(true),
        ("hid" | "windowControlsOverlay" | "eyeDropper" | "documentPictureInPicture", _, _) => {
            Some(false)
        }
        ("contacts", Chromium, Android) => Some(true),
        ("contacts", _, _) => Some(false),
        ("barcodeDetector", Chromium, Windows | Linux) => Some(false),
        ("barcodeDetector", Chromium, Macos | Android) => Some(true),
        ("barcodeDetector", _, _) => None,
        ("share", Chromium, Windows | Macos | Linux | Android) => Some(true),
        ("share", MobileSafari, _) => Some(true),
        ("share", Firefox, _) => Some(false),
        ("serial", Chromium, Android) => {
            chrome_major.map(|major| major >= ANDROID_CHROME_SERIAL_MIN_MAJOR)
        }
        ("serial", Chromium, _) => Some(true),
        ("serial", _, _) => Some(false),
        ("notification", MobileSafari, Ios) => Some(false),
        ("notification", _, _) => Some(true),
        _ => None,
    }
}

pub(super) const APIS: [(&str, &str); 22] = [
    ("chrome", "window.chrome"),
    ("userAgentData", "navigator.userAgentData"),
    ("deviceMemory", "navigator.deviceMemory"),
    ("getBattery", "navigator.getBattery"),
    ("connection", "navigator.connection"),
    ("oscpu", "navigator.oscpu"),
    ("applePaySession", "window.ApplePaySession"),
    ("audioSession", "navigator.audioSession"),
    ("safari", "window.safari"),
    ("keyboard", "navigator.keyboard"),
    ("bluetooth", "navigator.bluetooth"),
    ("usb", "navigator.usb"),
    ("xr", "navigator.xr"),
    ("hid", "navigator.hid"),
    ("serial", "navigator.serial"),
    ("windowControlsOverlay", "navigator.windowControlsOverlay"),
    ("eyeDropper", "window.EyeDropper"),
    (
        "documentPictureInPicture",
        "window.documentPictureInPicture",
    ),
    ("contacts", "navigator.contacts"),
    ("barcodeDetector", "window.BarcodeDetector"),
    ("share", "navigator.share"),
    ("notification", "window.Notification"),
];

pub(super) fn apis(persona: &Persona, readings: &Map<String, Value>, findings: &mut Findings) {
    let Some(features) = at(readings, "features").and_then(Value::as_object) else {
        return;
    };
    for (key, surface) in APIS {
        let (Some(found), Some(expected)) = (
            features.get(key).and_then(Value::as_bool),
            api_expected(persona.browser, persona.os, persona.chrome_major, key),
        ) else {
            continue;
        };
        if found == expected {
            continue;
        }
        let engine_level = matches!(
            key,
            "chrome" | "userAgentData" | "deviceMemory" | "getBattery" | "connection" | "oscpu"
        );
        let severity = match (found, engine_level) {
            (_, true) => Severity::High,
            (true, false) => Severity::Medium,
            (false, false) => Severity::Low,
        };
        let reason = if found {
            format!("{} has no {surface}", persona.describe())
        } else {
            format!("{} always has {surface}", persona.describe())
        };
        findings.push(
            if found {
                "api_present_vs_persona"
            } else {
                "api_missing_vs_persona"
            },
            severity,
            ["navigator.userAgent", surface],
            [json!(persona.user_agent), json!(found)],
            "the APIs a browser exposes are decided by its engine and its operating system",
            reason,
        );
    }
}

pub(super) fn plugins(persona: &Persona, readings: &Map<String, Value>, findings: &mut Findings) {
    let Some(count) = number(readings, "plugins_length") else {
        return;
    };
    if persona.mobile && count > 0.0 {
        findings.push(
            "plugins_vs_device",
            Severity::High,
            ["navigator.userAgent", "navigator.plugins.length"],
            [json!(persona.user_agent), json!(count)],
            "a phone browser lists no plugins",
            "Chrome on Android and Safari on iOS have an empty plugin list",
        );
    }
    if let Some(pdf) = flag(readings, "pdf_viewer_enabled")
        && !persona.mobile
        && pdf != (count > 0.0)
    {
        findings.push(
            "pdf_viewer_vs_plugins",
            Severity::Medium,
            ["navigator.pdfViewerEnabled", "navigator.plugins.length"],
            [json!(pdf), json!(count)],
            "the PDF viewer is what the plugin list of a desktop Chromium holds",
            "one says there is a PDF viewer and the other says there is not",
        );
    }
}

pub(super) fn touch(
    persona: &Persona,
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    let Some(on_touch_start) = flag(readings, "features.onTouchStart") else {
        return;
    };
    let points = fp.max_touch_points().value().copied();
    if persona.mobile && !on_touch_start {
        findings.push(
            "touch_vs_device",
            Severity::High,
            ["navigator.userAgent", "'ontouchstart' in window"],
            [json!(persona.user_agent), json!(false)],
            "a phone fires touch events",
            "maxTouchPoints alone was set; the touch events were not turned on",
        );
    }
    if !persona.mobile && points == Some(0) && on_touch_start {
        findings.push(
            "touch_vs_device",
            Severity::Medium,
            ["navigator.maxTouchPoints", "'ontouchstart' in window"],
            [json!(0), json!(true)],
            "touch events come with touch points",
            "the page fires touch events on a device that claims none",
        );
    }
}

pub(super) fn locale(fp: &Fingerprint, readings: &Map<String, Value>, findings: &mut Findings) {
    let Some(language) = fp.locale().as_str() else {
        return;
    };
    if let Some(list) = fp.languages().as_str()
        && let Some(first) = list
            .split(',')
            .next()
            .map(|tag| tag.split(';').next().unwrap_or(tag).trim())
        && !first.is_empty()
        && !first.eq_ignore_ascii_case(language)
    {
        findings.push(
            "language_vs_languages",
            Severity::High,
            ["navigator.language", "navigator.languages[0]"],
            [json!(language), json!(first)],
            "navigator.language is the first entry of navigator.languages",
            "the two were set apart",
        );
    }
    if let Some(intl) = text(readings, "intl_locale")
        && language_of(intl) != language_of(language)
    {
        findings.push(
            "intl_vs_language",
            Severity::High,
            [
                "navigator.language",
                "Intl.DateTimeFormat().resolvedOptions().locale",
            ],
            [json!(language), json!(intl)],
            "Chrome formats dates and numbers in the browser's own language",
            "navigator.language was changed and the Intl locale was not (a locale override moves both)",
        );
    }
    if let Some(locales) = at(readings, "intl_locales").and_then(Value::as_object) {
        for (constructor, value) in locales {
            if let Some(value) = value.as_str()
                && language_of(value) != language_of(language)
            {
                findings.push(
                    "intl_vs_language",
                    Severity::Medium,
                    [
                        "navigator.language",
                        &format!("Intl.{constructor}().resolvedOptions().locale"),
                    ],
                    [json!(language), json!(value)],
                    "every Intl constructor defaults to the browser's own locale",
                    "one Intl constructor was changed and another was not",
                );
            }
        }
    }
}

/// The language subtag of a BCP 47 tag, lower-cased (`en-US` gives `en`).
fn language_of(tag: &str) -> String {
    tag.split(['-', '_'])
        .next()
        .unwrap_or(tag)
        .to_ascii_lowercase()
}

pub(super) fn time_zone(fp: &Fingerprint, readings: &Map<String, Value>, findings: &mut Findings) {
    const JANUARY_MONTH: u8 = 1;
    const JULY_MONTH: u8 = 7;
    const SECONDS_PER_MINUTE: f64 = 60.0;
    const TIMEZONE_OFFSET_TOLERANCE_MINUTES: f64 = 0.5;

    let Some(zone) = fp.timezone().as_str() else {
        return;
    };
    let tz = match jiff::tz::TimeZone::get(zone) {
        Ok(tz) => tz,
        Err(error) => {
            tracing::debug!(zone, %error, "unknown time zone in consistency check");
            return;
        }
    };
    for (month, key) in [("january", "january"), ("july", "july")] {
        let Some(found) = number(readings, &format!("time_zone_offsets.{key}")) else {
            continue;
        };
        let instant = match format!(
            "2024-{:02}-15T12:00:00Z",
            if month == "january" {
                JANUARY_MONTH
            } else {
                JULY_MONTH
            }
        )
        .parse::<jiff::Timestamp>()
        {
            Ok(instant) => instant,
            Err(error) => {
                tracing::debug!(month, %error, "invalid reference timestamp in consistency check");
                continue;
            }
        };
        // Negated because JS getTimezoneOffset reports minutes west of UTC, opposite of jiff.
        let expected = -f64::from(tz.to_offset(instant).seconds()) / SECONDS_PER_MINUTE;
        if (found - expected).abs() > TIMEZONE_OFFSET_TOLERANCE_MINUTES {
            findings.push(
                "offset_vs_zone",
                Severity::High,
                [
                    "Intl.DateTimeFormat().resolvedOptions().timeZone",
                    &format!("new Date(2024, {month}).getTimezoneOffset()"),
                ],
                [json!(zone), json!(found)],
                format!("{zone} is {expected} minutes from UTC in {month}"),
                "Intl was changed and Date was not (a time zone override moves both)",
            );
        }
    }
}

const APPLE_VOICES: [&str; 8] = [
    "Samantha", "Alex", "Daniel", "Karen", "Moira", "Tessa", "Fred", "Victoria",
];
const LINUX_VOICE_TOKENS: [&str; 5] = ["espeak", "festival", "speech-dispatcher", "mbrola", "pico"];

pub(super) fn voices(persona: &Persona, fp: &Fingerprint, findings: &mut Findings) {
    let Some(list) = fp.speech_voices().value() else {
        return;
    };
    let microsoft: Vec<&str> = list
        .iter()
        .filter(|voice| voice.name.starts_with("Microsoft "))
        .map(|voice| voice.name.as_str())
        .collect();
    let apple: Vec<&str> = list
        .iter()
        .filter(|voice| APPLE_VOICES.contains(&voice.name.as_str()))
        .map(|voice| voice.name.as_str())
        .collect();
    if !microsoft.is_empty() && persona.os != OsType::Windows {
        findings.push(
            "voices_vs_os",
            Severity::Medium,
            ["navigator.userAgent", "speechSynthesis.getVoices()"],
            [json!(persona.user_agent), json!(microsoft)],
            "the Microsoft voices are Windows's",
            format!("{} has no Microsoft voice", persona.os_name()),
        );
    }
    if !apple.is_empty() && !matches!(persona.os, OsType::Macos | OsType::Ios) {
        findings.push(
            "voices_vs_os",
            Severity::Medium,
            ["navigator.userAgent", "speechSynthesis.getVoices()"],
            [json!(persona.user_agent), json!(apple)],
            "Samantha, Alex and the other named voices are Apple's",
            format!("{} has no Apple voice", persona.os_name()),
        );
    }
    let linux_voices: Vec<&str> = list
        .iter()
        .filter(|voice| {
            let lower = voice.name.to_ascii_lowercase();
            LINUX_VOICE_TOKENS.iter().any(|tok| lower.contains(tok))
        })
        .map(|voice| voice.name.as_str())
        .collect();
    if !linux_voices.is_empty() && !matches!(persona.os, OsType::Linux | OsType::Android) {
        findings.push(
            "speech_voices_vs_os",
            Severity::Medium,
            ["navigator.userAgent", "speechSynthesis.getVoices()"],
            [json!(persona.user_agent), json!(linux_voices)],
            "eSpeak, Festival and Speech Dispatcher voices belong to Linux",
            format!("{} does not ship Linux TTS voices", persona.os_name()),
        );
    }
    let google_voices: Vec<&str> = list
        .iter()
        .filter(|voice| voice.name.starts_with("Google "))
        .map(|voice| voice.name.as_str())
        .collect();
    if !google_voices.is_empty() && !persona.browser.is_chromium() {
        findings.push(
            "speech_voices_vs_os",
            Severity::Medium,
            ["navigator.userAgent", "speechSynthesis.getVoices()"],
            [json!(persona.user_agent), json!(google_voices)],
            "Google network TTS voices are Chromium-only",
            format!(
                "{} does not expose Chrome Google TTS voices",
                persona.browser_name()
            ),
        );
    }
}

/// The keyboard map against the layout the persona's locale has: the shared
/// table is [`KeyboardLayout::for_locale`].
pub(super) fn keyboard(fp: &Fingerprint, readings: &Map<String, Value>, findings: &mut Findings) {
    let (Some(sample), Some(language)) = (
        at(readings, "keyboard.sample").and_then(Value::as_object),
        fp.locale().as_str(),
    ) else {
        return;
    };
    let Some(found) = KeyboardLayout::of_sample(sample) else {
        return;
    };
    if let Some(expected) = KeyboardLayout::for_locale(language)
        && expected != found
    {
        findings.push(
            "keyboard_vs_locale",
            Severity::Low,
            ["navigator.language", "navigator.keyboard.getLayoutMap()"],
            [json!(language), json!(found.as_str())],
            format!("a {language} machine has a {} keyboard", expected.as_str()),
            format!("the keyboard map is {}", found.as_str()),
        );
    }
}

pub(super) fn storage(persona: &Persona, readings: &Map<String, Value>, findings: &mut Findings) {
    const MIN_DESKTOP_STORAGE_QUOTA_BYTES: f64 = 1_073_741_824.0;
    let Some(quota) = number(readings, "storage.quota") else {
        return;
    };
    if !persona.mobile && quota < MIN_DESKTOP_STORAGE_QUOTA_BYTES {
        findings.push(
            "storage_quota_vs_device",
            Severity::Low,
            ["navigator.userAgent", "navigator.storage.estimate().quota"],
            [json!(persona.user_agent), json!(quota)],
            "a desktop disk gives a site tens of gigabytes of quota",
            "a quota under a gigabyte is an incognito context or a tiny disk",
        );
    }
}

pub(super) fn battery(fp: &Fingerprint, findings: &mut Findings) {
    let Some(battery) = fp.battery().value() else {
        return;
    };
    if battery.charging && battery.level < 1.0 && battery.charging_time == 0.0 {
        findings.push(
            "battery_shape",
            Severity::Low,
            ["battery.level", "battery.chargingTime"],
            [json!(battery.level), json!(0)],
            "a battery that is still charging has a time to full; zero is what a full one reports",
            "the level is below 100 % while the charging time is 0",
        );
    }
}
