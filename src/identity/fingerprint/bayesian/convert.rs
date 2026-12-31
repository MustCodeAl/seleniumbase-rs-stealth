use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::super::generator::GeneratedFingerprint;
use super::super::{BrowserType, ColorScheme, OsType};

/// Cross-engine conversions from a [`GeneratedFingerprint`] to CDP commands and Chromium CLI flags.
#[derive(Clone, Debug, Default)]
pub struct FingerprintConverter;

impl FingerprintConverter {
    /// Emits ready-to-execute CDP `(method, params)` tuples for `Emulation.*` and `Network.*`.
    #[must_use]
    pub fn to_cdp_commands(fp: &GeneratedFingerprint) -> Vec<(String, Value)> {
        let mut cmds = Vec::new();
        if let Some(ua) = &fp.profile.user_agent {
            let os = fp.profile.os.unwrap_or(OsType::Windows);
            let browser = fp.profile.browser.unwrap_or(BrowserType::Chromium);
            let mut params = json!({
                "userAgent": ua,
                "acceptLanguage": fp.profile.languages.join(","),
                "platform": fp.profile.platform.as_deref().unwrap_or_else(|| os.platform()),
            });
            if browser.is_chromium()
                && os != OsType::Ios
                && let Some(ch) = &fp.profile.client_hints
            {
                let mut meta = json!({
                    "brands": ch.brands,
                    "fullVersionList": ch.full_version_list,
                    "fullVersion": ch.ua_full_version,
                    "platform": ch.platform,
                    "platformVersion": ch.platform_version,
                    "architecture": ch.architecture,
                    "model": ch.model,
                    "mobile": ch.mobile,
                    "bitness": ch.bitness,
                    "wow64": ch.wow64,
                });
                if !ch.form_factors.is_empty() {
                    meta["formFactors"] = json!(ch.form_factors);
                }
                params["userAgentMetadata"] = meta;
            }
            cmds.push(("Emulation.setUserAgentOverride".to_owned(), params));
        }

        cmds.push((
            "Emulation.setDeviceMetricsOverride".to_owned(),
            json!({
                "width": fp.display.width,
                "height": fp.display.height,
                "deviceScaleFactor": fp.display.pixel_ratio,
                "mobile": fp.profile.os.is_some_and(|os| os.is_mobile()),
            }),
        ));

        if let Some(tz) = &fp.profile.timezone {
            cmds.push((
                "Emulation.setTimezoneOverride".to_owned(),
                json!({ "timezoneId": tz }),
            ));
        }

        if let Some(lang) = fp.profile.languages.first() {
            cmds.push((
                "Emulation.setLocaleOverride".to_owned(),
                json!({ "locale": lang }),
            ));
        }

        if !fp.headers.is_empty() {
            let extra: BTreeMap<&String, &String> = fp
                .headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent"))
                .collect();
            if !extra.is_empty() {
                cmds.push((
                    "Network.setExtraHTTPHeaders".to_owned(),
                    json!({ "headers": extra }),
                ));
            }
        }
        cmds
    }

    /// Emits coherent Chromium command-line launch flags matching `fp`.
    #[must_use]
    pub fn to_chromium_launch_args(fp: &GeneratedFingerprint) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(ua) = &fp.profile.user_agent {
            args.push(format!("--user-agent={ua}"));
        }
        args.push(format!(
            "--window-size={},{}",
            fp.display.width, fp.display.height
        ));
        args.push(format!(
            "--force-device-scale-factor={}",
            fp.display.pixel_ratio
        ));
        if let Some(lang) = fp.profile.languages.first() {
            args.push(format!("--lang={lang}"));
        }
        args
    }

    /// Emits a Playwright-compatible browser context options JSON object for `fp`.
    #[must_use]
    pub fn to_playwright_context_options(fp: &GeneratedFingerprint) -> Value {
        let extra_headers: BTreeMap<&String, &String> = fp
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent"))
            .collect();
        let color_scheme = match fp.profile.color_scheme {
            Some(ColorScheme::Dark) => "dark",
            _ => "light",
        };
        let is_mobile = fp.profile.os.is_some_and(|os| os.is_mobile());
        json!({
            "userAgent": fp.profile.user_agent,
            "viewport": {
                "width": fp.display.width,
                "height": fp.display.height,
            },
            "deviceScaleFactor": fp.display.pixel_ratio,
            "isMobile": is_mobile,
            "hasTouch": is_mobile || fp.profile.max_touch_points.is_some_and(|t| t > 0),
            "locale": fp.profile.languages.first(),
            "timezoneId": fp.profile.timezone,
            "colorScheme": color_scheme,
            "extraHTTPHeaders": extra_headers,
        })
    }

    /// Serializes the generated fingerprint metadata to pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json_pretty(fp: &GeneratedFingerprint) -> Result<String, serde_json::Error> {
        let payload = json!({
            "profile": fp.profile,
            "headers": fp.headers,
            "client_hints": fp.client_hints,
            "audio": fp.audio,
            "gpu": fp.gpu,
            "webgpu": fp.webgpu,
            "display": fp.display,
            "media_devices": fp.media_devices,
            "battery": fp.battery,
            "network": fp.network,
            "fonts": fp.fonts,
        });
        serde_json::to_string_pretty(&payload)
    }
}

/// Coherence audit report for a [`GeneratedFingerprint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoherenceAudit {
    /// Score from `0` (incoherent) to `100` (fully coherent).
    pub score: u8,
    /// Specific cross-layer contradictions detected.
    pub issues: Vec<String>,
}

impl CoherenceAudit {
    /// Returns `true` when zero contradictions were found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Audits cross-layer coherence across UA, platform, Client Hints, GPU renderer, and viewport.
#[must_use]
pub fn audit_coherence(fp: &GeneratedFingerprint) -> CoherenceAudit {
    const ISSUE_SCORE_PENALTY: usize = 20;
    const MAX_COHERENCE_SCORE: u8 = 100;
    let mut issues = Vec::new();
    let ua = fp.profile.user_agent.as_deref().unwrap_or_default();
    let platform = fp.profile.platform.as_deref().unwrap_or_default();
    let renderer = fp.gpu.renderer.as_str();

    if ua.contains("Windows") && !platform.is_empty() && !platform.contains("Win") {
        issues.push(format!(
            "Windows User-Agent paired with non-Windows platform '{platform}'"
        ));
    }
    if ua.contains("Macintosh") && !platform.is_empty() && !platform.contains("Mac") {
        issues.push(format!(
            "macOS User-Agent paired with non-Mac platform '{platform}'"
        ));
    }
    if ua.contains("Windows") && renderer.contains("Apple") {
        issues.push(format!(
            "Windows User-Agent paired with Apple GPU renderer '{renderer}'"
        ));
    }
    if ua.contains("Macintosh") && renderer.contains("Direct3D") {
        issues.push(format!(
            "macOS User-Agent paired with Direct3D renderer '{renderer}'"
        ));
    }
    if let Some(ch) = &fp.profile.client_hints {
        if ua.contains("Windows") && !ch.platform.eq_ignore_ascii_case("Windows") {
            issues.push(format!(
                "Windows UA conflicts with Sec-CH-UA-Platform '{}'",
                ch.platform
            ));
        }
        if ua.contains("Macintosh") && !ch.platform.eq_ignore_ascii_case("macOS") {
            issues.push(format!(
                "macOS UA conflicts with Sec-CH-UA-Platform '{}'",
                ch.platform
            ));
        }
    }
    if fp.display.width == 0 || fp.display.height == 0 {
        issues.push("display dimensions cannot be zero".to_owned());
    }

    let penalty = u8::try_from(issues.len().saturating_mul(ISSUE_SCORE_PENALTY))
        .unwrap_or(MAX_COHERENCE_SCORE);
    CoherenceAudit {
        score: MAX_COHERENCE_SCORE.saturating_sub(penalty),
        issues,
    }
}
