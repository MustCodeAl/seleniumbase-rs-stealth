//! Unified User-Agent string parser for browser brand, engine, OS, and version metadata.
//!
//! Consolidates User-Agent inspection across identity synthesis, version alignment,
//! profile conversion, coherence auditing, and client-side protocol overrides onto one
//! single source of truth: [`UserAgentInfo::parse`].

use std::fmt;

use serde_json::Value;

use super::super::{BrandVersion, BrowserBrand, BrowserType, OsType};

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
        UserAgentInfo::parse_version(text)
    }

    /// Applies `align` when `major > 0`, returning an unchanged clone otherwise.
    pub(crate) fn align_major<T: Clone>(
        target: &T,
        major: u32,
        align: impl FnOnce(&T, &Self) -> T,
    ) -> T {
        if major == 0 {
            return target.clone();
        }
        align(target, &Self::new(major))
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
}

impl fmt::Display for BrowserVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.full {
            Some(full) => f.write_str(full),
            None => write!(f, "{}", self.major),
        }
    }
}

/// Ordered product prefixes inspected when parsing a primary browser version from a full
/// User-Agent string.
///
/// Chromium engine tokens (`Chrome/`, `HeadlessChrome/`, `CriOS/`, `Chromium/`) appear before
/// `Vivaldi/` so Vivaldi User-Agents resolve their primary alignment version to the Chromium
/// engine major (matching `core_version` and `Sec-CH-UA`), while [`UserAgentInfo::vivaldi_version`]
/// captures the Vivaldi app version separately.
const PRIMARY_VERSION_PREFIXES: &[&str] = &[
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
];

const CHROMIUM_PREFIXES: &[&str] = &["HeadlessChrome/", "Chrome/", "CriOS/", "Chromium/"];
const EDGE_PREFIXES: &[&str] = &["HeadlessEdg/", "Edg/", "EdgA/", "EdgiOS/"];
const OPERA_PREFIXES: &[&str] = &["OPR/", "OPT/", "Opera/"];
const FIREFOX_PREFIXES: &[&str] = &["Firefox/", "FxiOS/"];

/// Structured browser, operating-system, and version metadata parsed from a `User-Agent` string.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UserAgentInfo {
    /// Browser brand detected from User-Agent product tokens, if recognized.
    pub brand: Option<BrowserBrand>,
    /// Browser engine family inferred from `brand` and `os_type`, if recognized.
    pub browser_type: Option<BrowserType>,
    /// Operating system detected from User-Agent platform tokens, if recognized.
    pub os_type: Option<OsType>,
    /// Primary browser version token matching [`BrowserVersion::parse`].
    pub version: Option<BrowserVersion>,
    /// Underlying Chromium engine version (`Chrome/`, `HeadlessChrome/`, `CriOS/`, `Chromium/`).
    pub chromium_version: Option<BrowserVersion>,
    /// Opera product version (`OPR/`, `OPT/`, `Opera/`), when present.
    pub opera_version: Option<BrowserVersion>,
    /// Vivaldi product version (`Vivaldi/`), when present.
    pub vivaldi_version: Option<BrowserVersion>,
    /// Safari release version (`Version/X.Y`), when present alongside `Safari`.
    pub safari_version: Option<BrowserVersion>,
    /// Whether the User-Agent indicates a mobile browser or OS.
    pub is_mobile: bool,
}

impl UserAgentInfo {
    /// Parses browser brand, engine family, operating system, and version tokens from `ua`.
    #[must_use]
    pub fn parse(ua: &str) -> Self {
        let trimmed = ua.trim();
        let os_type = Self::parse_os(trimmed);
        let chromium_version = first_version(trimmed, CHROMIUM_PREFIXES);
        let opera_version = first_version(trimmed, OPERA_PREFIXES);
        let vivaldi_version = Self::version_after(trimmed, "Vivaldi/");
        let safari_version = if trimmed.contains("Safari") && !has_any(trimmed, FIREFOX_PREFIXES) {
            Self::version_after(trimmed, "Version/")
        } else {
            None
        };
        let brand = detect_brand(trimmed);
        let browser_type = brand.map(|b| b.browser_type(os_type.unwrap_or_default()));
        let version = Self::parse_version(trimmed);
        let is_mobile = matches!(os_type, Some(OsType::Android | OsType::Ios))
            || trimmed.contains("Mobile")
            || trimmed.contains("EdgA/")
            || trimmed.contains("EdgiOS/")
            || trimmed.contains("FxiOS/")
            || trimmed.contains("CriOS/")
            || trimmed.contains("OPT/");

        Self {
            brand,
            browser_type,
            os_type,
            version,
            chromium_version,
            opera_version,
            vivaldi_version,
            safari_version,
            is_mobile,
        }
    }

    /// Parses the primary [`BrowserVersion`] from a full User-Agent string, a CDP
    /// `Browser.getVersion` product string (`"Chrome/160.0.8190.12"`), or a bare version
    /// (`"160"` or `"150.0"`).
    #[must_use]
    pub fn parse_version(text: &str) -> Option<BrowserVersion> {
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
        if let Some(parsed) = first_version(trimmed, PRIMARY_VERSION_PREFIXES) {
            return Some(parsed);
        }
        if trimmed.contains("Safari/")
            && let Some(parsed) = Self::version_after(trimmed, "Version/")
        {
            return Some(parsed);
        }
        Self::version_after(trimmed, "Safari/")
    }

    /// Parses the dotted version token immediately following `prefix` inside `text` into a
    /// [`BrowserVersion`].
    #[must_use]
    pub fn version_after(text: &str, prefix: &str) -> Option<BrowserVersion> {
        let (_, rest) = text.split_once(prefix)?;
        parse_version_token(rest)
    }

    /// Returns the raw dotted version string immediately following `prefix` inside `text`
    /// (for example `"156.0.0.0"` after `"Chrome/"` or `"26.0"` after `"Version/"`),
    /// validated to have a non-zero numeric major version.
    #[must_use]
    pub fn raw_version_after(text: &str, prefix: &str) -> Option<String> {
        let (_, rest) = text.split_once(prefix)?;
        let end = rest
            .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
            .unwrap_or(rest.len());
        let token = rest[..end].trim_end_matches('.');
        parse_version_token(token).map(|_| token.to_owned())
    }

    /// Parses the operating system named by `ua`, if it matches an [`OsType`] modeled by this crate.
    #[must_use]
    pub fn parse_os(ua: &str) -> Option<OsType> {
        let lower = ua.to_ascii_lowercase();
        if lower.contains("iphone") || lower.contains("ipad") || lower.contains("ipod") {
            Some(OsType::Ios)
        } else if lower.contains("android") {
            Some(OsType::Android)
        } else if lower.contains("windows") {
            Some(OsType::Windows)
        } else if lower.contains("mac os") || lower.contains("macintosh") {
            Some(OsType::Macos)
        } else if lower.contains("linux") || lower.contains("x11") {
            Some(OsType::Linux)
        } else {
            None
        }
    }

    /// Resolves the canonical [`BrowserBrand`] from `browser_type`, an optional User-Agent string,
    /// and optional Client Hints brand entries.
    #[must_use]
    pub fn infer_brand(
        browser_type: BrowserType,
        ua: Option<&str>,
        hints_brands: &[BrandVersion],
    ) -> BrowserBrand {
        match browser_type {
            BrowserType::Firefox => BrowserBrand::Firefox,
            BrowserType::Safari | BrowserType::MobileSafari => BrowserBrand::Safari,
            BrowserType::Chromium => {
                if let Some(parsed_brand) = ua.and_then(|text| Self::parse(text).brand)
                    && matches!(
                        parsed_brand,
                        BrowserBrand::Edge
                            | BrowserBrand::Opera
                            | BrowserBrand::Vivaldi
                            | BrowserBrand::Firefox
                    )
                {
                    return parsed_brand;
                }
                for entry in hints_brands {
                    match entry.brand.as_str() {
                        "Microsoft Edge" => return BrowserBrand::Edge,
                        "Opera" => return BrowserBrand::Opera,
                        "Brave" => return BrowserBrand::Brave,
                        "Vivaldi" => return BrowserBrand::Vivaldi,
                        _ => {}
                    }
                }
                BrowserBrand::Chrome
            }
        }
    }

    /// Returns the underlying Chromium major version when present.
    #[must_use]
    pub const fn chromium_major(&self) -> Option<u32> {
        match &self.chromium_version {
            Some(ver) => Some(ver.major),
            None => None,
        }
    }

    /// Returns the primary browser major version when present.
    #[must_use]
    pub const fn major(&self) -> Option<u32> {
        match &self.version {
            Some(ver) => Some(ver.major),
            None => None,
        }
    }

    /// Returns the Opera major version (`OPR/`, `OPT/`, or `Opera/`) when present.
    #[must_use]
    pub const fn opera_major(&self) -> Option<u32> {
        match &self.opera_version {
            Some(ver) => Some(ver.major),
            None => None,
        }
    }

    /// Returns `true` when the User-Agent carries any Chromium-family engine or fork token.
    #[must_use]
    pub const fn is_chromium_family(&self) -> bool {
        matches!(
            self.brand,
            Some(
                BrowserBrand::Chrome
                    | BrowserBrand::Edge
                    | BrowserBrand::Brave
                    | BrowserBrand::Opera
                    | BrowserBrand::Vivaldi
            )
        )
    }
}

fn has_any(text: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| text.contains(prefix))
}

fn first_version(text: &str, prefixes: &[&str]) -> Option<BrowserVersion> {
    prefixes
        .iter()
        .find_map(|prefix| UserAgentInfo::version_after(text, prefix))
}

fn detect_brand(ua: &str) -> Option<BrowserBrand> {
    if has_any(ua, EDGE_PREFIXES) {
        Some(BrowserBrand::Edge)
    } else if has_any(ua, OPERA_PREFIXES) {
        Some(BrowserBrand::Opera)
    } else if ua.contains("Vivaldi/") {
        Some(BrowserBrand::Vivaldi)
    } else if has_any(ua, FIREFOX_PREFIXES) {
        Some(BrowserBrand::Firefox)
    } else if has_any(ua, CHROMIUM_PREFIXES) || ua.contains("Chrome") {
        Some(BrowserBrand::Chrome)
    } else if ua.contains("Safari") {
        Some(BrowserBrand::Safari)
    } else {
        None
    }
}

pub(crate) fn is_frozen_zero_build(token: &str, major: u32) -> bool {
    token == format!("{major}.0.0.0")
}

pub(crate) fn parse_version_token(raw: &str) -> Option<BrowserVersion> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_and_mobile_brands_os_and_versions() {
        let edge = UserAgentInfo::parse(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.3400.1",
        );
        assert_eq!(edge.brand, Some(BrowserBrand::Edge));
        assert_eq!(edge.browser_type, Some(BrowserType::Chromium));
        assert_eq!(edge.os_type, Some(OsType::Windows));
        assert_eq!(edge.major(), Some(157));
        assert_eq!(edge.chromium_major(), Some(157));
        assert!(!edge.is_mobile);

        let vivaldi = UserAgentInfo::parse(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Vivaldi/7.3.3635.9",
        );
        assert_eq!(vivaldi.brand, Some(BrowserBrand::Vivaldi));
        assert_eq!(vivaldi.os_type, Some(OsType::Linux));
        assert_eq!(vivaldi.major(), Some(155));
        assert_eq!(
            vivaldi
                .vivaldi_version
                .as_ref()
                .and_then(|v| v.full.as_deref()),
            Some("7.3.3635.9")
        );

        let opera = UserAgentInfo::parse(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 OPR/136.0.0.0",
        );
        assert_eq!(opera.brand, Some(BrowserBrand::Opera));
        assert_eq!(opera.os_type, Some(OsType::Macos));
        assert_eq!(opera.opera_major(), Some(136));
        assert_eq!(opera.chromium_major(), Some(152));

        let firefox = UserAgentInfo::parse(
            "Mozilla/5.0 (Android 14; Mobile; rv:157.0) Gecko/157.0 Firefox/157.0",
        );
        assert_eq!(firefox.brand, Some(BrowserBrand::Firefox));
        assert_eq!(firefox.browser_type, Some(BrowserType::Firefox));
        assert_eq!(firefox.os_type, Some(OsType::Android));
        assert_eq!(firefox.major(), Some(157));
        assert!(firefox.is_mobile);

        let ios_safari = UserAgentInfo::parse(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(ios_safari.brand, Some(BrowserBrand::Safari));
        assert_eq!(ios_safari.browser_type, Some(BrowserType::MobileSafari));
        assert_eq!(ios_safari.os_type, Some(OsType::Ios));
        assert_eq!(
            ios_safari
                .safari_version
                .as_ref()
                .and_then(|v| v.full.as_deref()),
            Some("26.0")
        );
        assert!(ios_safari.is_mobile);
    }

    #[test]
    fn infer_brand_prefers_ua_fork_tokens_then_client_hints() {
        let brave_hints = [BrandVersion::new("Brave", "158")];
        assert_eq!(
            UserAgentInfo::infer_brand(
                BrowserType::Chromium,
                Some("Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36"),
                &brave_hints,
            ),
            BrowserBrand::Brave
        );
        let vivaldi_hints = [BrandVersion::new("Vivaldi", "155")];
        assert_eq!(
            UserAgentInfo::infer_brand(BrowserType::Chromium, None, &vivaldi_hints),
            BrowserBrand::Vivaldi
        );
        assert_eq!(
            UserAgentInfo::infer_brand(BrowserType::Firefox, None, &brave_hints),
            BrowserBrand::Firefox
        );
    }
}
