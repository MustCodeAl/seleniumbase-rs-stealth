use serde_json::{Map, Value, json};

use super::common::{Findings, Persona, Severity, at, flag, number};
use crate::identity::fingerprint::{BrowserBrand, BrowserType, Fingerprint, OsType};

fn check_platform_consistency(persona: &Persona, fp: &Fingerprint, findings: &mut Findings) {
    let Some(platform) = fp.platform().as_str() else {
        return;
    };
    let ok = match persona.os {
        OsType::Windows => platform.starts_with("Win"),
        OsType::Macos => platform.contains("Mac"),
        OsType::Linux => platform.contains("Linux") && !platform.contains("arm"),
        OsType::Android => platform.contains("Linux") || platform.contains("arm"),
        OsType::Ios => platform.contains("iP"),
    };
    if !ok {
        findings.push(
            "platform_vs_user_agent",
            Severity::High,
            ["navigator.userAgent", "navigator.platform"],
            [json!(&persona.user_agent), json!(platform)],
            format!("{} reports a platform of its own family", persona.os_name()),
            "the user agent and navigator.platform name different systems",
        );
    }
}

fn check_client_hints_consistency(persona: &Persona, fp: &Fingerprint, findings: &mut Findings) {
    let ua = &persona.user_agent;
    let Some(hints) = fp.client_hints().value() else {
        return;
    };
    let expected_platform = match persona.os {
        OsType::Windows => "Windows",
        OsType::Macos => "macOS",
        OsType::Linux => "Linux",
        OsType::Android => "Android",
        OsType::Ios => "",
    };
    if !hints.platform.is_empty() && hints.platform != expected_platform {
        findings.push(
            "client_hints_vs_user_agent",
            Severity::High,
            ["navigator.userAgent", "navigator.userAgentData.platform"],
            [json!(ua), json!(hints.platform)],
            "the Client Hints platform names the system of the user agent",
            format!(
                "the user agent says {} and the hints say {}",
                persona.os_name(),
                hints.platform
            ),
        );
    }
    let ua_mobile = ua.contains(" Mobile");
    if hints.mobile != ua_mobile {
        findings.push(
            "client_hints_vs_user_agent",
            Severity::High,
            ["navigator.userAgent", "navigator.userAgentData.mobile"],
            [json!(ua), json!(hints.mobile)],
            "the Mobile token of the user agent and the mobile hint say the same",
            "one says mobile and the other does not",
        );
    }
    if let Some(major) = persona.chrome_major {
        let brand_major = hints
            .brands
            .iter()
            .chain(hints.full_version_list.iter())
            .filter(|brand| !brand.brand.contains("Not") && !brand.brand.contains("Brand"))
            .find_map(|brand| brand.version.split('.').next()?.parse::<u32>().ok());
        if let Some(brand_major) = brand_major
            && brand_major != major
        {
            findings.push(
                "client_hints_vs_user_agent",
                Severity::High,
                ["navigator.userAgent", "navigator.userAgentData.brands"],
                [json!(ua), json!(brand_major)],
                "the brands name the Chromium major of the user agent",
                format!("the user agent is Chrome {major} and the brands say {brand_major}"),
            );
        }
        if let Some(full_major) = hints
            .ua_full_version
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            && full_major != major
        {
            findings.push(
                "client_hints_vs_user_agent",
                Severity::High,
                [
                    "navigator.userAgent",
                    "navigator.userAgentData uaFullVersion",
                ],
                [json!(ua), json!(hints.ua_full_version)],
                "the full version is the user agent's major, continued",
                format!(
                    "the user agent is Chrome {major} and the full version is {}",
                    hints.ua_full_version
                ),
            );
        }
    }
    if persona.os == OsType::Android && !(hints.architecture.is_empty() && hints.bitness.is_empty())
    {
        findings.push(
            "client_hints_vs_user_agent",
            Severity::Medium,
            [
                "navigator.userAgent",
                "navigator.userAgentData architecture, bitness",
            ],
            [
                json!(ua),
                json!(format!("{} {}", hints.architecture, hints.bitness)),
            ],
            "Chrome on Android reports no architecture and no bitness",
            "an Android persona with a desktop's architecture",
        );
    }
    if hints
        .brands
        .iter()
        .any(|brand| brand.brand.contains("Headless"))
    {
        findings.push(
            "client_hints_vs_user_agent",
            Severity::High,
            ["navigator.userAgent", "navigator.userAgentData.brands"],
            [
                json!(ua),
                json!(
                    hints
                        .brands
                        .iter()
                        .map(|b| b.brand.as_str())
                        .collect::<Vec<_>>()
                ),
            ],
            "the brands of a browser a person uses name Chrome, not HeadlessChrome",
            "the user agent was changed and the brands still say HeadlessChrome",
        );
    }
}

fn check_brand_client_hints_consistency(
    persona: &Persona,
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    let Some(hints) = fp.client_hints().value() else {
        return;
    };
    let ua = &persona.user_agent;
    let has_brand = |name: &str| {
        hints
            .brands
            .iter()
            .chain(hints.full_version_list.iter())
            .any(|b| b.brand == name)
    };
    let reported: Vec<&str> = hints.brands.iter().map(|b| b.brand.as_str()).collect();
    let parsed_ua = super::super::UserAgentInfo::parse(ua);
    let is_edge_ua = parsed_ua.brand == Some(BrowserBrand::Edge);
    let is_opera_ua = parsed_ua.brand == Some(BrowserBrand::Opera);
    let is_vivaldi_ua = parsed_ua.brand == Some(BrowserBrand::Vivaldi);
    let is_brave = flag(readings, "features.isBrave") == Some(true)
        || fp.browser_brand() == BrowserBrand::Brave;

    let expected_brand = if is_edge_ua || fp.browser_brand() == BrowserBrand::Edge {
        Some("Microsoft Edge")
    } else if is_opera_ua || fp.browser_brand() == BrowserBrand::Opera {
        Some("Opera")
    } else if is_brave {
        Some("Brave")
    } else if is_vivaldi_ua || fp.browser_brand() == BrowserBrand::Vivaldi {
        Some("Vivaldi")
    } else {
        None
    };

    if let Some(expected) = expected_brand
        && !has_brand(expected)
    {
        findings.push(
            "brand_vs_client_hints",
            Severity::High,
            ["navigator.userAgent", "navigator.userAgentData.brands"],
            [json!(ua), json!(reported)],
            format!("{expected} includes `{expected}` in Sec-CH-UA"),
            format!("Sec-CH-UA brands omit expected brand `{expected}`"),
        );
    }

    if persona.browser == BrowserType::Chromium
        && !is_edge_ua
        && !is_opera_ua
        && !is_vivaldi_ua
        && fp.browser_brand() == BrowserBrand::Chrome
        && (has_brand("Microsoft Edge") || has_brand("Opera"))
    {
        findings.push(
            "brand_vs_client_hints",
            Severity::High,
            ["navigator.userAgent", "navigator.userAgentData.brands"],
            [json!(ua), json!(reported)],
            "Edge and Opera Client Hints brands pair with Edge/Opera user-agent tokens",
            "Sec-CH-UA claims Edge or Opera while User-Agent claims plain Chrome",
        );
    }
}

pub(super) fn identity(
    persona: &Persona,
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    if persona.user_agent.is_empty() {
        return;
    }
    check_platform_consistency(persona, fp, findings);
    check_client_hints_consistency(persona, fp, findings);
    check_brand_client_hints_consistency(persona, fp, readings, findings);
}

pub(super) fn engine(
    persona: &Persona,
    fp: &Fingerprint,
    readings: &Map<String, Value>,
    findings: &mut Findings,
) {
    const V8_EVAL_TO_STRING_LEN: f64 = 33.0;
    const NON_V8_EVAL_TO_STRING_LEN: f64 = 37.0;
    const EVAL_LEN_TOLERANCE: f64 = 0.5;

    let ua = &persona.user_agent;
    if let Some(vendor) = fp.vendor().as_str() {
        let expected = match persona.browser {
            BrowserType::Chromium => "Google Inc.",
            BrowserType::Firefox => "",
            BrowserType::Safari | BrowserType::MobileSafari => "Apple Computer, Inc.",
        };
        if vendor != expected {
            findings.push(
                "vendor_vs_user_agent",
                Severity::High,
                ["navigator.userAgent", "navigator.vendor"],
                [json!(ua), json!(vendor)],
                format!("{} reports the vendor '{expected}'", persona.browser_name()),
                "the user agent and navigator.vendor name different browsers",
            );
        }
    }
    if let Some(product_sub) = fp.product_sub().as_str() {
        let expected = match persona.browser {
            BrowserType::Firefox => "20100101",
            _ => "20030107",
        };
        if product_sub != expected {
            findings.push(
                "product_sub_vs_user_agent",
                Severity::High,
                ["navigator.userAgent", "navigator.productSub"],
                [json!(ua), json!(product_sub)],
                format!("{} reports productSub {expected}", persona.browser_name()),
                "the user agent and navigator.productSub name different browsers",
            );
        }
    }
    if let Some(etsl) = number(readings, "engine.etsl") {
        let expected = match persona.browser {
            BrowserType::Chromium => V8_EVAL_TO_STRING_LEN,
            _ => NON_V8_EVAL_TO_STRING_LEN,
        };
        if (etsl - expected).abs() > EVAL_LEN_TOLERANCE {
            findings.push(
                "engine_vs_user_agent",
                Severity::High,
                ["navigator.userAgent", "eval.toString().length"],
                [json!(ua), json!(etsl)],
                "V8 prints eval in 33 characters; SpiderMonkey and JavaScriptCore in 37",
                "the user agent claims one engine and the script runs on another; no spoof can change this",
            );
        }
    }
}

pub(super) fn webdriver(persona: &Persona, readings: &Map<String, Value>, findings: &mut Findings) {
    if flag(readings, "webdriver") == Some(true) {
        findings.push(
            "webdriver",
            Severity::High,
            ["navigator.userAgent", "navigator.webdriver"],
            [json!(persona.user_agent), json!(true)],
            "an unautomated browser leaves navigator.webdriver false",
            "navigator.webdriver is true",
        );
    }
    if let Some(globals) = at(readings, "automation_globals").and_then(Value::as_array)
        && !globals.is_empty()
    {
        findings.push(
            "webdriver",
            Severity::High,
            ["navigator.userAgent", "window/document automation globals"],
            [json!(persona.user_agent), Value::Array(globals.clone())],
            "an unautomated browser has no $cdc_*, __webdriver_*, or __selenium_* globals",
            "residual WebDriver automation globals are exposed on window or document",
        );
    }
}
