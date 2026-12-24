//! Live browser version parsing and dynamic fingerprint alignment.
//!
//! Static tables in [`super::super::catalog`] support deterministic offline synthesis
//! and measured wire specs. When driving a live browser, call
//! [`super::Fingerprint::align_to_browser_version`] or
//! [`super::Fingerprint::align_to_major`] so the claimed User-Agent,
//! `core_version`, `app_version`, and Chromium Client Hints match the running
//! binary even for future browser majors not yet listed in the offline tables.

use std::fmt;

use serde_json::Value;

use super::super::catalog::known_full_version;
use super::super::randomize::{self, PRESET_OPERA_MAJOR};
use super::super::{BrowserBrand, BrowserType, ClientHints};

/// Parsed browser major version with an optional real multi-segment build string.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BrowserVersion {
    /// Major release number (for example `160` for Chrome 160 or `150` for Firefox 150).
    pub major: u32,
    /// Full version reported by a live browser (for example `"160.0.8190.12"` or `"150.0"`),
    /// omitted when only a major or frozen `.0.0.0` token was supplied.
    pub full: Option<String>,
}

impl BrowserVersion {
    /// Creates a version carrying only a major release number.
    #[must_use]
    pub const fn new(major: u32) -> Self {
        Self { major, full: None }
    }

    /// Creates a version carrying both a major number and an explicit full build string.
    #[must_use]
    pub fn with_full(major: u32, full: impl Into<String>) -> Self {
        let full = full.into();
        let trimmed = full.trim();
        let kept = (!trimmed.is_empty() && !is_frozen_zero_build(trimmed, major))
            .then(|| trimmed.to_owned());
        Self { major, full: kept }
    }

    /// Parses a browser version from a CDP `Browser.getVersion` product string
    /// (such as `"Chrome/160.0.8190.12"` or `"HeadlessChrome/165.0.8250.3"`),
    /// a full User-Agent string, or a bare version (such as `"160"` or `"150.0"`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }
        if !trimmed.contains(char::is_whitespace) {
            if let Some((_, version_part)) = trimmed.split_once('/') {
                return parse_version_token(version_part);
            }
            return parse_version_token(trimmed);
        }
        for prefix in [
            "HeadlessEdg/",
            "Edg/",
            "EdgA/",
            "EdgiOS/",
            "OPR/",
            "OPT/",
            "Firefox/",
            "FxiOS/",
            "HeadlessChrome/",
            "Chrome/",
            "CriOS/",
            "Chromium/",
            "Vivaldi/",
        ] {
            if let Some(parsed) = version_after_prefix(trimmed, prefix) {
                return Some(parsed);
            }
        }
        if trimmed.contains("Safari/")
            && let Some(parsed) = version_after_prefix(trimmed, "Version/")
        {
            return Some(parsed);
        }
        version_after_prefix(trimmed, "Safari/")
    }

    /// Extracts the live browser version from a CDP `Browser.getVersion` response.
    ///
    /// Reads `"product"` before `"userAgent"` because Chromium always reports
    /// the real binary version in `"product"` even when `--user-agent` is overridden.
    #[must_use]
    pub fn from_cdp_version(value: &Value) -> Option<Self> {
        value
            .get("product")
            .and_then(Value::as_str)
            .and_then(Self::parse)
            .or_else(|| {
                value
                    .get("userAgent")
                    .and_then(Value::as_str)
                    .and_then(Self::parse)
            })
    }

    /// Extracts the live browser version from a WebDriver / BiDi capability or
    /// status payload (reading `browserVersion` in standard capability nesting
    /// before falling back to CDP's `product` / `userAgent` fields).
    #[cfg(any(feature = "client", test))]
    #[must_use]
    pub(crate) fn from_webdriver_version(value: &Value) -> Option<Self> {
        let capability_version = value
            .get("browserVersion")
            .or_else(|| value.pointer("/capabilities/browserVersion"))
            .or_else(|| value.pointer("/value/capabilities/browserVersion"))
            .or_else(|| value.pointer("/value/browserVersion"))
            .and_then(Value::as_str)
            .and_then(Self::parse);
        capability_version.or_else(|| Self::from_cdp_version(value))
    }

    /// Returns the explicit full version when known, falling back to `{major}.0.0.0`.
    #[must_use]
    pub fn full_or_zero(&self) -> String {
        self.full
            .clone()
            .unwrap_or_else(|| format!("{}.0.0.0", self.major))
    }

    /// Resolves the Chromium full version: live full build first, then the
    /// offline known-build table, finally `{major}.0.0.0`.
    #[must_use]
    pub(crate) fn chromium_full_version(&self) -> String {
        if let Some(full) = &self.full {
            return full.clone();
        }
        known_full_version(self.major).map_or_else(
            || format!("{}.0.0.0", self.major),
            |row| row.full_version.to_owned(),
        )
    }
}

impl fmt::Display for BrowserVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.full {
            Some(full) => f.write_str(full),
            None => write!(f, "{}", self.major),
        }
    }
}

/// Extracts an explicit Chrome/Chromium version and an explicit Opera version
/// from raw version text when aligning an Opera persona.
pub(in crate::identity::fingerprint) struct AlignmentVersions {
    pub(in crate::identity::fingerprint) primary: BrowserVersion,
    pub(in crate::identity::fingerprint) opera_major: Option<u32>,
    pub(in crate::identity::fingerprint) chrome_version: Option<BrowserVersion>,
}

impl AlignmentVersions {
    pub(in crate::identity::fingerprint) fn parse(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        let opera_major = version_after_prefix(trimmed, "OPR/")
            .or_else(|| version_after_prefix(trimmed, "OPT/"))
            .or_else(|| version_after_prefix(trimmed, "Opera/"))
            .map(|ver| ver.major);
        let chrome_version = version_after_prefix(trimmed, "HeadlessChrome/")
            .or_else(|| version_after_prefix(trimmed, "Chrome/"))
            .or_else(|| version_after_prefix(trimmed, "CriOS/"))
            .or_else(|| version_after_prefix(trimmed, "Chromium/"));
        let primary = BrowserVersion::parse(trimmed)?;
        Some(Self {
            primary,
            opera_major,
            chrome_version,
        })
    }
}

fn is_frozen_zero_build(token: &str, major: u32) -> bool {
    token == format!("{major}.0.0.0")
}

fn version_after_prefix(text: &str, prefix: &str) -> Option<BrowserVersion> {
    let (_, rest) = text.split_once(prefix)?;
    parse_version_token(rest)
}

fn parse_version_token(raw: &str) -> Option<BrowserVersion> {
    let end = raw
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(raw.len());
    let token = &raw[..end];
    if token.is_empty() || token.starts_with('.') || token.ends_with('.') || token.contains("..") {
        return None;
    }
    let mut parts = token.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    if major == 0 {
        return None;
    }
    let mut segment_count = 1usize;
    for part in parts {
        part.parse::<u32>().ok()?;
        segment_count += 1;
    }
    let full = (segment_count > 1 && !is_frozen_zero_build(token, major)).then(|| token.to_owned());
    Some(BrowserVersion { major, full })
}

fn replace_token_version(text: &str, prefix: &str, replacement: &str) -> String {
    let Some(start) = text.find(prefix) else {
        return text.to_owned();
    };
    let version_start = start + prefix.len();
    let rest = &text[version_start..];
    let version_len = rest
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(rest.len());
    if version_len == 0 {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + replacement.len());
    out.push_str(&text[..version_start]);
    out.push_str(replacement);
    out.push_str(&rest[version_len..]);
    out
}

/// Rewrites browser version tokens inside `ua` to match `brand` and `aligned`.
pub(in crate::identity::fingerprint) fn rewrite_user_agent(
    ua: &str,
    brand: BrowserBrand,
    aligned: &AlignmentVersions,
) -> String {
    match brand {
        BrowserBrand::Chrome | BrowserBrand::Brave | BrowserBrand::Vivaldi => {
            let frozen = format!("{}.0.0.0", aligned.primary.major);
            let updated = replace_token_version(ua, "Chrome/", &frozen);
            replace_token_version(&updated, "CriOS/", &frozen)
        }
        BrowserBrand::Edge => {
            let frozen = format!("{}.0.0.0", aligned.primary.major);
            let updated = replace_token_version(ua, "Chrome/", &frozen);
            let updated = replace_token_version(&updated, "HeadlessEdg/", &frozen);
            let updated = replace_token_version(&updated, "Edg/", &frozen);
            let updated = replace_token_version(&updated, "EdgA/", &frozen);
            replace_token_version(&updated, "EdgiOS/", &frozen)
        }
        BrowserBrand::Opera => {
            let mut updated = ua.to_owned();
            let chrome_major = aligned
                .chrome_version
                .as_ref()
                .map(|ver| ver.major)
                .or_else(|| {
                    aligned
                        .opera_major
                        .is_none()
                        .then_some(aligned.primary.major)
                });
            if let Some(major) = chrome_major {
                let frozen = format!("{major}.0.0.0");
                updated = replace_token_version(&updated, "Chrome/", &frozen);
            }
            if let Some(opera_major) = aligned.opera_major {
                let frozen = format!("{opera_major}.0.0.0");
                updated = replace_token_version(&updated, "OPR/", &frozen);
                updated = replace_token_version(&updated, "OPT/", &frozen);
            }
            updated
        }
        BrowserBrand::Firefox => {
            let major_dot_zero = format!("{}.0", aligned.primary.major);
            let updated = replace_token_version(ua, "rv:", &major_dot_zero);
            let updated = replace_token_version(&updated, "Firefox/", &major_dot_zero);
            let updated = replace_token_version(&updated, "FxiOS/", &major_dot_zero);
            if updated.contains("Gecko/") && !updated.contains("Gecko/20100101") {
                replace_token_version(&updated, "Gecko/", &major_dot_zero)
            } else {
                updated
            }
        }
        BrowserBrand::Safari => {
            let safari_ver = aligned
                .primary
                .full
                .clone()
                .unwrap_or_else(|| format!("{}.0", aligned.primary.major));
            replace_token_version(ua, "Version/", &safari_ver)
        }
    }
}

/// Recomputes Chromium Client Hints brand lists and full versions for `aligned`
/// while preserving all platform/device fields on `existing`.
pub(in crate::identity::fingerprint) fn align_client_hints(
    existing: &ClientHints,
    brand: BrowserBrand,
    aligned: &AlignmentVersions,
) -> ClientHints {
    let recomputed = build_brand_hints(brand, aligned, existing);
    ClientHints {
        brands: recomputed.brands,
        full_version_list: recomputed.full_version_list,
        ua_full_version: recomputed.ua_full_version,
        platform: existing.platform.clone(),
        platform_version: existing.platform_version.clone(),
        architecture: existing.architecture.clone(),
        bitness: existing.bitness.clone(),
        model: existing.model.clone(),
        mobile: existing.mobile,
        wow64: existing.wow64,
        form_factors: existing.form_factors.clone(),
    }
}

fn build_brand_hints(
    brand: BrowserBrand,
    aligned: &AlignmentVersions,
    existing: &ClientHints,
) -> ClientHints {
    match brand {
        BrowserBrand::Edge => {
            let major = aligned.primary.major;
            let full = aligned.primary.full_or_zero();
            randomize::chromium_brand_hints(
                major,
                "Microsoft Edge",
                major,
                major,
                &full,
                &full,
                &full,
            )
        }
        BrowserBrand::Brave => {
            let major = aligned.primary.major;
            let full = aligned.primary.chromium_full_version();
            randomize::chromium_brand_hints(major, "Brave", major, major, &full, &full, &full)
        }
        BrowserBrand::Opera => {
            let chrome_ver = aligned.chrome_version.as_ref().unwrap_or(&aligned.primary);
            let existing_chrome = existing
                .brands
                .iter()
                .find(|entry| entry.brand == "Chromium")
                .and_then(|entry| entry.version.parse::<u32>().ok());
            let chrome_major = if aligned.chrome_version.is_some() || aligned.opera_major.is_none()
            {
                chrome_ver.major
            } else {
                existing_chrome.unwrap_or(chrome_ver.major)
            };
            let existing_opera = existing
                .brands
                .iter()
                .find(|entry| entry.brand == "Opera")
                .and_then(|entry| entry.version.parse::<u32>().ok());
            let opera_major = aligned
                .opera_major
                .or(existing_opera)
                .unwrap_or(PRESET_OPERA_MAJOR);
            let chrome_full = if aligned.chrome_version.is_some() || aligned.opera_major.is_none() {
                chrome_ver.chromium_full_version()
            } else {
                BrowserVersion::new(chrome_major).chromium_full_version()
            };
            let opera_full = format!("{opera_major}.0.0.0");
            randomize::chromium_brand_hints(
                chrome_major,
                "Opera",
                opera_major,
                chrome_major,
                &opera_full,
                &chrome_full,
                &chrome_full,
            )
        }
        _ => {
            let major = aligned.primary.major;
            let full = aligned.primary.chromium_full_version();
            randomize::chromium_brand_hints(
                major,
                "Google Chrome",
                major,
                major,
                &full,
                &full,
                &full,
            )
        }
    }
}

/// Returns the updated `core_version` for a persona after aligning to `aligned`.
pub(in crate::identity::fingerprint) fn aligned_core_version(
    browser_type: BrowserType,
    brand: BrowserBrand,
    existing_core: Option<u32>,
    aligned: &AlignmentVersions,
) -> Option<u32> {
    if browser_type.is_webkit() {
        return None;
    }
    if brand == BrowserBrand::Opera
        && aligned.chrome_version.is_none()
        && aligned.opera_major.is_some()
    {
        return existing_core;
    }
    Some(
        aligned
            .chrome_version
            .as_ref()
            .map_or(aligned.primary.major, |ver| ver.major),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::identity::fingerprint::{
        Fingerprint, FingerprintGenerator, OsType, ProfileFingerprint, Spoof,
    };

    #[test]
    fn browser_version_parses_cdp_products_user_agents_and_bare_versions() {
        let chrome_160 = BrowserVersion::parse("Chrome/160.0.8190.12").expect("chrome 160");
        assert_eq!(chrome_160.major, 160);
        assert_eq!(chrome_160.full.as_deref(), Some("160.0.8190.12"));

        let headless_165 =
            BrowserVersion::parse("HeadlessChrome/165.0.8250.3").expect("headless 165");
        assert_eq!(headless_165.major, 165);
        assert_eq!(headless_165.full.as_deref(), Some("165.0.8250.3"));

        let firefox_150 = BrowserVersion::parse(
            "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0",
        )
        .expect("firefox 150");
        assert_eq!(firefox_150.major, 150);
        assert_eq!(firefox_150.full.as_deref(), Some("150.0"));

        let edge_162 = BrowserVersion::parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/162.0.0.0 Safari/537.36 Edg/162.0.3400.1",
        )
        .expect("edge 162");
        assert_eq!(edge_162.major, 162);
        assert_eq!(edge_162.full.as_deref(), Some("162.0.3400.1"));

        let safari_27 = BrowserVersion::parse(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15",
        )
        .expect("safari 27.1");
        assert_eq!(safari_27.major, 27);
        assert_eq!(safari_27.full.as_deref(), Some("27.1"));

        let bare = BrowserVersion::parse("165").expect("bare major");
        assert_eq!(bare.major, 165);
        assert_eq!(bare.full, None);

        let frozen = BrowserVersion::parse("Chrome/165.0.0.0").expect("frozen ua");
        assert_eq!(frozen.major, 165);
        assert_eq!(frozen.full, None);

        let cdp = BrowserVersion::from_cdp_version(&json!({
            "product": "Chrome/165.0.8250.3",
            "userAgent": "Mozilla/5.0 (...) Chrome/159.0.0.0 Safari/537.36"
        }))
        .expect("cdp version");
        assert_eq!(cdp.major, 165);
        assert_eq!(cdp.full.as_deref(), Some("165.0.8250.3"));

        for invalid in ["", "   ", "0", "Chrome/0.1", "Chrome/abc", "Chrome/160..1"] {
            assert_eq!(BrowserVersion::parse(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn align_chrome_and_edge_future_majors_stay_coherent() {
        for (product, expected_major, expected_full) in [
            ("Chrome/160.0.8190.12", 160, "160.0.8190.12"),
            ("HeadlessChrome/165.0.8250.3", 165, "165.0.8250.3"),
        ] {
            let randomized = Fingerprint::randomized(OsType::Macos, 42);
            assert!(!randomized.is_version_pinned());
            let aligned = randomized.align_to_browser_version(product);
            assert!(aligned.is_version_pinned());
            assert_eq!(aligned.core_version(), Some(expected_major));
            let ua = aligned.user_agent().as_str().expect("aligned ua");
            assert!(
                ua.contains(&format!("Chrome/{expected_major}.0.0.0")),
                "{ua}"
            );
            let hints = aligned.client_hints().value().expect("aligned hints");
            assert_eq!(hints.ua_full_version, expected_full);
            assert!(
                hints
                    .brands
                    .iter()
                    .any(|b| b.brand == "Google Chrome" && b.version == expected_major.to_string())
            );
            assert!(
                hints
                    .full_version_list
                    .iter()
                    .any(|b| b.brand == "Chromium" && b.version == expected_full)
            );
            let report = aligned.validate();
            assert!(
                report.is_coherent() && report.warnings.is_empty(),
                "aligned Chrome {expected_major} should be coherent: {report:?}"
            );
        }

        let edge = Fingerprint::edge_desktop().align_to_browser_version("Edg/162.0.3400.1");
        assert_eq!(edge.core_version(), Some(162));
        let edge_ua = edge.user_agent().as_str().expect("edge ua");
        assert!(edge_ua.contains("Chrome/162.0.0.0"), "{edge_ua}");
        assert!(edge_ua.contains("Edg/162.0.0.0"), "{edge_ua}");
        let edge_report = edge.validate();
        assert!(
            edge_report.is_coherent() && edge_report.warnings.is_empty(),
            "{edge_report:?}"
        );

        let edge_android = Fingerprint::edge_android().align_to_major(162);
        let edge_android_ua = edge_android.user_agent().as_str().expect("edge android ua");
        assert!(
            edge_android_ua.contains("EdgA/162.0.0.0"),
            "{edge_android_ua}"
        );
        assert!(edge_android.validate().is_coherent());
    }

    #[test]
    fn align_firefox_brave_vivaldi_opera_and_safari_future_versions() {
        let ff_desktop = Fingerprint::firefox_desktop().align_to_browser_version("Firefox/150.0");
        assert_eq!(ff_desktop.core_version(), Some(150));
        let ff_ua = ff_desktop.user_agent().as_str().expect("firefox ua");
        assert!(ff_ua.contains("rv:150.0"), "{ff_ua}");
        assert!(ff_ua.contains("Gecko/20100101"), "{ff_ua}");
        assert!(ff_ua.contains("Firefox/150.0"), "{ff_ua}");
        assert!(ff_desktop.client_hints().is_off());
        let ff_report = ff_desktop.validate();
        assert!(
            ff_report.is_coherent() && ff_report.warnings.is_empty(),
            "{ff_report:?}"
        );

        let ff_android = Fingerprint::firefox_android().align_to_major(150);
        let ffa_ua = ff_android
            .user_agent()
            .as_str()
            .expect("firefox android ua");
        assert!(
            ffa_ua.contains("rv:150.0) Gecko/150.0 Firefox/150.0"),
            "{ffa_ua}"
        );
        assert!(ff_android.validate().is_coherent());

        let brave = Fingerprint::brave_desktop().align_to_major(165);
        assert_eq!(brave.core_version(), Some(165));
        assert!(
            brave
                .client_hints()
                .value()
                .expect("brave hints")
                .brands
                .iter()
                .any(|b| b.brand == "Brave" && b.version == "165")
        );
        assert!(brave.validate().is_coherent());

        let vivaldi = Fingerprint::vivaldi_desktop().align_to_major(165);
        assert_eq!(vivaldi.core_version(), Some(165));
        assert!(
            vivaldi
                .user_agent()
                .as_str()
                .expect("vivaldi ua")
                .contains("Chrome/165.0.0.0")
        );
        assert!(vivaldi.validate().is_coherent());

        let opera = Fingerprint::opera_desktop().align_to_browser_version(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36 OPR/140.0.0.0",
        );
        let opera_ua = opera.user_agent().as_str().expect("opera ua");
        assert!(opera_ua.contains("Chrome/160.0.0.0"), "{opera_ua}");
        assert!(opera_ua.contains("OPR/140.0.0.0"), "{opera_ua}");
        assert_eq!(opera.core_version(), Some(160));
        assert!(opera.validate().is_coherent());

        let safari = Fingerprint::safari_macos().align_to_browser_version("Safari/27.1");
        assert_eq!(safari.core_version(), None);
        assert!(
            safari
                .user_agent()
                .as_str()
                .expect("safari ua")
                .contains("Version/27.1")
        );
        assert!(safari.validate().is_coherent());
    }

    #[test]
    fn version_pin_and_natural_ua_and_profile_alignment_work() {
        assert!(!Fingerprint::windows_desktop().is_version_pinned());
        assert!(!Fingerprint::macos_desktop().is_version_pinned());
        assert!(!Fingerprint::firefox_desktop().is_version_pinned());
        assert!(!Fingerprint::randomized(OsType::Linux, 7).is_version_pinned());
        assert!(
            !FingerprintGenerator::new(7)
                .os(OsType::Macos)
                .generate()
                .fingerprint
                .is_version_pinned()
        );
        assert!(
            FingerprintGenerator::new(7)
                .os(OsType::Macos)
                .major(160)
                .generate()
                .fingerprint
                .is_version_pinned()
        );
        assert!(Fingerprint::randomized_with_major(OsType::Macos, 7, 160).is_version_pinned());

        let minimal = Fingerprint::builder()
            .timezone("Europe/Berlin")
            .build()
            .expect("minimal fingerprint");
        let aligned_minimal = minimal.align_to_major(165);
        assert_eq!(aligned_minimal.user_agent(), &Spoof::Natural);

        let pinned = Fingerprint::randomized_with_major(OsType::Macos, 7, 160);
        let serialized = serde_json::to_string(&pinned).expect("serialize");
        let restored: Fingerprint = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(pinned, restored);

        let profile =
            ProfileFingerprint::from_fingerprint(&Fingerprint::randomized(OsType::Macos, 3))
                .align_to_browser_version("Chrome/165.0.8250.3");
        assert!(
            profile
                .user_agent
                .as_deref()
                .is_some_and(|ua| ua.contains("Chrome/165.0.0.0"))
        );
        assert_eq!(
            profile
                .client_hints
                .as_ref()
                .map(|ch| ch.ua_full_version.as_str()),
            Some("165.0.8250.3")
        );
    }

    #[test]
    fn parses_headless_edge_and_webdriver_browser_version_payloads() {
        let edge = BrowserVersion::parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) HeadlessChrome/157.0.0.0 Safari/537.36 HeadlessEdg/157.0.3400.1",
        )
        .expect("headless edge version");
        assert_eq!(edge.major, 157);
        assert_eq!(edge.full.as_deref(), Some("157.0.3400.1"));

        for (payload, expected_major, expected_full) in [
            (json!({ "browserVersion": "159.0" }), 159, Some("159.0")),
            (
                json!({ "capabilities": { "browserName": "firefox", "browserVersion": "159.0.2" } }),
                159,
                Some("159.0.2"),
            ),
            (
                json!({ "value": { "capabilities": { "browserVersion": "160.0" } } }),
                160,
                Some("160.0"),
            ),
            (json!({ "product": "Firefox/158.0" }), 158, Some("158.0")),
        ] {
            let parsed = BrowserVersion::from_webdriver_version(&payload)
                .unwrap_or_else(|| panic!("expected version from {payload}"));
            assert_eq!(parsed.major, expected_major, "{payload}");
            assert_eq!(parsed.full.as_deref(), expected_full, "{payload}");
        }

        let aligned_headless_edge = rewrite_user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36 HeadlessEdg/155.0.0.0",
            BrowserBrand::Edge,
            &AlignmentVersions::parse("158.0.0.0").expect("version 158"),
        );
        assert!(
            aligned_headless_edge.contains("HeadlessChrome/158.0.0.0")
                && aligned_headless_edge.contains("HeadlessEdg/158.0.0.0"),
            "expected both HeadlessChrome and HeadlessEdg aligned: {aligned_headless_edge}"
        );

        let profile = ProfileFingerprint {
            user_agent: Some(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36 HeadlessEdg/155.0.0.0"
                    .to_owned(),
            ),
            browser_brand: None,
            client_hints: Some(
                crate::identity::fingerprint::ClientHintsHighEntropy::for_brand(
                    OsType::Windows,
                    BrowserBrand::Edge,
                    155,
                ),
            ),
            ..ProfileFingerprint::default()
        };
        let aligned_profile = profile.align_to_major(158);
        let aligned_ua = aligned_profile.user_agent.as_deref().expect("aligned ua");
        assert!(
            aligned_ua.contains("HeadlessEdg/158.0.0.0"),
            "expected ProfileFingerprint to infer Edge and align HeadlessEdg: {aligned_ua}"
        );
        assert!(
            aligned_profile.client_hints.as_ref().is_some_and(|ch| ch
                .brands
                .iter()
                .any(|b| b.brand == "Microsoft Edge" && b.version == "158")),
            "expected aligned Microsoft Edge client hints: {:?}",
            aligned_profile.client_hints
        );
    }

    #[test]
    fn parses_vivaldi_user_agents_preferring_chromium_major_when_present() {
        let vivaldi_with_chrome = BrowserVersion::parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Vivaldi/7.3.3635.9",
        )
        .expect("vivaldi with chrome");
        assert_eq!(vivaldi_with_chrome.major, 155);

        let vivaldi_only =
            BrowserVersion::parse("Mozilla/5.0 (X11; Linux x86_64) Vivaldi/7.3.3635.9")
                .expect("vivaldi token");
        assert_eq!(vivaldi_only.major, 7);
        assert_eq!(vivaldi_only.full.as_deref(), Some("7.3.3635.9"));
    }
}
