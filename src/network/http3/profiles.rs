//! `phantom-profile` catalog resolution and HTTP/3 request-template selection.

use phantom::profile::catalog::{
    self, LayerSupport, ProfileDefinition, ProfileLayer, RequestTemplateKind,
};
use phantom::profile::{ClientProfile, RequestField};

use super::error::Http3Error;
use super::request::Http3RequestKind;

pub(super) const DEFAULT_PROFILE: &str = "chrome-159-macos";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserFamily {
    Chrome,
    Edge,
    Firefox,
    Brave,
    Opera,
    Safari,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlatformKind {
    Macos,
    Windows,
    Linux,
    Android,
    Ios,
}

impl PlatformKind {
    const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CatalogEntry {
    pub(super) selector: &'static str,
    browser: BrowserFamily,
    major: u32,
    platform: PlatformKind,
    intel_mac: bool,
}

pub(super) const CATALOG_ENTRIES: &[CatalogEntry] = &[
    CatalogEntry {
        selector: "chrome-159-macos",
        browser: BrowserFamily::Chrome,
        major: 159,
        platform: PlatformKind::Macos,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-158-macos",
        browser: BrowserFamily::Chrome,
        major: 158,
        platform: PlatformKind::Macos,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-158-windows",
        browser: BrowserFamily::Chrome,
        major: 158,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-158-linux",
        browser: BrowserFamily::Chrome,
        major: 158,
        platform: PlatformKind::Linux,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-157-macos",
        browser: BrowserFamily::Chrome,
        major: 157,
        platform: PlatformKind::Macos,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-157-windows",
        browser: BrowserFamily::Chrome,
        major: 157,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-157-linux",
        browser: BrowserFamily::Chrome,
        major: 157,
        platform: PlatformKind::Linux,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-156-macos",
        browser: BrowserFamily::Chrome,
        major: 156,
        platform: PlatformKind::Macos,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-156-macos-intel",
        browser: BrowserFamily::Chrome,
        major: 156,
        platform: PlatformKind::Macos,
        intel_mac: true,
    },
    CatalogEntry {
        selector: "chrome-156-windows",
        browser: BrowserFamily::Chrome,
        major: 156,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-156-linux",
        browser: BrowserFamily::Chrome,
        major: 156,
        platform: PlatformKind::Linux,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-155-linux",
        browser: BrowserFamily::Chrome,
        major: 155,
        platform: PlatformKind::Linux,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-154-macos",
        browser: BrowserFamily::Chrome,
        major: 154,
        platform: PlatformKind::Macos,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-154-windows",
        browser: BrowserFamily::Chrome,
        major: 154,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "chrome-154-android",
        browser: BrowserFamily::Chrome,
        major: 154,
        platform: PlatformKind::Android,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "edge-157-windows",
        browser: BrowserFamily::Edge,
        major: 157,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "edge-154-windows",
        browser: BrowserFamily::Edge,
        major: 154,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "edge-153-windows",
        browser: BrowserFamily::Edge,
        major: 153,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "edge-153-android",
        browser: BrowserFamily::Edge,
        major: 153,
        platform: PlatformKind::Android,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "firefox-157-windows-r3",
        browser: BrowserFamily::Firefox,
        major: 157,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "firefox-156-android",
        browser: BrowserFamily::Firefox,
        major: 156,
        platform: PlatformKind::Android,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "brave-158-windows",
        browser: BrowserFamily::Brave,
        major: 158,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "brave-157-windows",
        browser: BrowserFamily::Brave,
        major: 157,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "brave-154-windows",
        browser: BrowserFamily::Brave,
        major: 154,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "brave-153-android",
        browser: BrowserFamily::Brave,
        major: 153,
        platform: PlatformKind::Android,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "opera-139-windows",
        browser: BrowserFamily::Opera,
        major: 139,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "opera-136-windows",
        browser: BrowserFamily::Opera,
        major: 136,
        platform: PlatformKind::Windows,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "opera-102-android",
        browser: BrowserFamily::Opera,
        major: 102,
        platform: PlatformKind::Android,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "safari-26-macos",
        browser: BrowserFamily::Safari,
        major: 26,
        platform: PlatformKind::Macos,
        intel_mac: false,
    },
    CatalogEntry {
        selector: "safari-26-ios",
        browser: BrowserFamily::Safari,
        major: 26,
        platform: PlatformKind::Ios,
        intel_mac: false,
    },
];

/// Resolves `name` to an exact `phantom-profile` catalog selector when present, or the closest
/// browser family and OS match in the compiled catalog.
pub(super) fn resolve_profile(name: &str) -> &'static str {
    let trimmed = name.trim();
    if let Ok(definition) = catalog::profile(trimmed) {
        return definition.selector();
    }

    let mut browser: Option<BrowserFamily> = None;
    let mut platform: Option<PlatformKind> = None;
    let mut major: Option<u32> = None;
    let mut intel_mac = false;

    for token in trimmed
        .split(['-', '_', '/', ' '])
        .filter(|s| !s.is_empty())
    {
        let lower = token.to_ascii_lowercase();
        match lower.as_str() {
            "chrome" | "chromium" | "vivaldi" => browser = Some(BrowserFamily::Chrome),
            "edge" | "edg" | "msedge" => browser = Some(BrowserFamily::Edge),
            "firefox" | "gecko" | "fx" => browser = Some(BrowserFamily::Firefox),
            "brave" => browser = Some(BrowserFamily::Brave),
            "opera" | "opr" => browser = Some(BrowserFamily::Opera),
            "safari" | "mobilesafari" | "webkit" => browser = Some(BrowserFamily::Safari),
            "macos" | "mac" | "darwin" | "osx" => platform = Some(PlatformKind::Macos),
            "windows" | "win" | "win32" | "win64" => platform = Some(PlatformKind::Windows),
            "linux" | "x11" => platform = Some(PlatformKind::Linux),
            "android" => platform = Some(PlatformKind::Android),
            "ios" | "iphone" | "ipad" | "ipados" => platform = Some(PlatformKind::Ios),
            "intel" | "x86" | "x64" => intel_mac = true,
            _ => {
                const MAX_BROWSER_MAJOR: u32 = 999;
                if major.is_none()
                    && let Ok(parsed) = lower.parse::<u32>()
                    && (1..=MAX_BROWSER_MAJOR).contains(&parsed)
                {
                    major = Some(parsed);
                }
            }
        }
    }

    let wanted_browser = browser.unwrap_or(BrowserFamily::Chrome);
    CATALOG_ENTRIES
        .iter()
        .max_by_key(|entry| {
            let browser_tier: u8 = if entry.browser == wanted_browser {
                2
            } else {
                u8::from(entry.browser == BrowserFamily::Chrome)
            };
            let platform_tier: u8 = match platform {
                Some(wanted) if wanted == entry.platform => 3,
                None if entry.platform == PlatformKind::Macos => 2,
                Some(wanted)
                    if wanted.is_mobile() == entry.platform.is_mobile()
                        || (wanted == PlatformKind::Ios
                            && entry.platform == PlatformKind::Macos) =>
                {
                    1
                }
                _ => 0,
            };
            let intel_tier = u8::from(entry.intel_mac == intel_mac);
            let version_closeness =
                major.map_or(u32::MAX, |wanted| u32::MAX - wanted.abs_diff(entry.major));
            (
                browser_tier,
                platform_tier,
                intel_tier,
                version_closeness,
                entry.major,
            )
        })
        .map_or(DEFAULT_PROFILE, |entry| entry.selector)
}

fn has_http3_layer(definition: &ProfileDefinition) -> bool {
    definition
        .evidence(ProfileLayer::Http3)
        .is_some_and(|evidence| evidence.support() == LayerSupport::Configured)
}

fn http3_transport_fallback(selector: &str) -> &'static str {
    match selector {
        "chrome-155-linux" => "chrome-156-linux",
        "firefox-156-android" => "firefox-157-windows-r3",
        "opera-102-android" => "chrome-154-android",
        _ => DEFAULT_PROFILE,
    }
}

pub(super) fn default_user_agent(selector: &str) -> &'static str {
    match selector {
        "chrome-158-macos" => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        }
        "chrome-158-windows" | "brave-158-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        }
        "chrome-158-linux" => {
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        }
        "chrome-157-macos" => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
        }
        "chrome-157-windows" | "brave-157-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
        }
        "chrome-157-linux" => {
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
        }
        "chrome-156-macos" | "chrome-156-macos-intel" => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        }
        "chrome-156-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        }
        "chrome-156-linux" => {
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        }
        "chrome-155-linux" => {
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        }
        "chrome-154-macos" => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
        }
        "chrome-154-windows" | "brave-154-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
        }
        "chrome-154-android" => {
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Mobile Safari/537.36"
        }
        "edge-157-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0"
        }
        "edge-154-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36 Edg/154.0.0.0"
        }
        "edge-153-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36 Edg/153.0.0.0"
        }
        "edge-153-android" => {
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Mobile Safari/537.36 EdgA/153.0.0.0"
        }
        "firefox-157-windows-r3" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:157.0) Gecko/20100101 Firefox/157.0"
        }
        "firefox-156-android" => {
            "Mozilla/5.0 (Android 15; Mobile; rv:156.0) Gecko/156.0 Firefox/156.0"
        }
        "brave-153-android" => {
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Mobile Safari/537.36"
        }
        "opera-139-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 OPR/139.0.0.0"
        }
        "opera-136-windows" => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 OPR/136.0.0.0"
        }
        "opera-102-android" => {
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Mobile Safari/537.36 OPR/102.0.0.0"
        }
        "safari-26-macos" => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0.1 Safari/605.1.15"
        }
        "safari-26-ios" => {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
        }
        _ => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
        }
    }
}

pub(super) fn select_profile_and_defaults(
    requested_profile: &str,
    request_kind: Http3RequestKind,
) -> Result<(ClientProfile, Vec<(String, String)>), Http3Error> {
    let resolved = resolve_profile(requested_profile);
    let mut definition = catalog::profile(resolved)
        .or_else(|_| catalog::profile(DEFAULT_PROFILE))
        .map_err(|source| Http3Error::ProfileCatalog {
            profile: requested_profile.to_owned(),
            source,
        })?;
    let mut effective_selector = definition.selector();
    if !has_http3_layer(definition) {
        effective_selector = http3_transport_fallback(effective_selector);
        definition =
            catalog::profile(effective_selector).map_err(|source| Http3Error::ProfileCatalog {
                profile: effective_selector.to_owned(),
                source,
            })?;
    }

    let candidates: &[RequestTemplateKind] = match request_kind {
        Http3RequestKind::Navigation => &[RequestTemplateKind::Navigation],
        Http3RequestKind::Subresource => &[
            RequestTemplateKind::Fetch,
            RequestTemplateKind::FetchNoStore,
            RequestTemplateKind::Navigation,
        ],
    };
    let template = candidates
        .iter()
        .find_map(|&kind| {
            definition
                .request_template(kind)
                .ok()
                .filter(|tmpl| tmpl.http3_fields.is_some())
        })
        .ok_or_else(|| Http3Error::Profile {
            profile: effective_selector.to_owned(),
            message: "profile has no HTTP/3 request template".to_owned(),
        })?;

    let mut required_fallbacks = Vec::new();
    if let Some(fields) = &template.http3_fields {
        for field in fields {
            if let RequestField::Caller {
                name,
                required: true,
            } = field
            {
                if name.eq_ignore_ascii_case("user-agent") {
                    required_fallbacks.push((
                        name.to_string(),
                        default_user_agent(effective_selector).to_owned(),
                    ));
                } else if name.eq_ignore_ascii_case("accept-language") {
                    required_fallbacks.push((name.to_string(), "en-US,en;q=0.9".to_owned()));
                }
            }
        }
    }

    let profile = definition
        .instantiate(&[ProfileLayer::Http3])
        .map_err(|source| Http3Error::ProfileCatalog {
            profile: effective_selector.to_owned(),
            source,
        })?
        .with_request_template(template);
    Ok((profile, required_fallbacks))
}
