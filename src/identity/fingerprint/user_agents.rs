use super::catalog::known_full_version;
use super::{BrandVersion, BrowserBrand, ClientHints, OsType};

/// Default Firefox major version claimed by Firefox presets.
pub const PRESET_FIREFOX_MAJOR: u32 = 157;

/// Default Opera major version claimed by [`Fingerprint::opera_desktop`](super::Fingerprint::opera_desktop).
pub const PRESET_OPERA_MAJOR: u32 = 136;

/// Chromium engine major paired with [`PRESET_OPERA_MAJOR`].
pub const PRESET_OPERA_CHROMIUM_MAJOR: u32 = 152;

/// Default Safari version claimed by Safari presets.
pub const PRESET_SAFARI_VERSION: &str = "26.0";

/// Form factor token included in Chromium User-Agent strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::identity::fingerprint) enum UserAgentForm {
    Desktop,
    Mobile,
}

/// A Chromium user agent. Chromium freezes everything after the major version.
pub(in crate::identity::fingerprint) fn chromium_user_agent(
    platform: &str,
    major: u32,
    form: UserAgentForm,
) -> String {
    let mobile = match form {
        UserAgentForm::Desktop => "",
        UserAgentForm::Mobile => " Mobile",
    };
    format!(
        "Mozilla/5.0 ({platform}) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/{major}.0.0.0{mobile} Safari/537.36"
    )
}

/// A realistic Chromium / Google Chrome user agent string for `os` and `major`.
///
/// Desktop targets and Android use Chrome's frozen UA reduction tokens (`10_15_7`
/// on macOS, `Android 10; K` on Android). iOS uses WebKit's `CriOS/` token.
#[must_use]
pub fn chromium_user_agent_for_os(os: OsType, major: u32) -> String {
    match os {
        OsType::Windows => {
            chromium_user_agent("Windows NT 10.0; Win64; x64", major, UserAgentForm::Desktop)
        }
        OsType::Macos => chromium_user_agent(
            "Macintosh; Intel Mac OS X 10_15_7",
            major,
            UserAgentForm::Desktop,
        ),
        OsType::Linux => chromium_user_agent("X11; Linux x86_64", major, UserAgentForm::Desktop),
        OsType::Android => {
            chromium_user_agent("Linux; Android 10; K", major, UserAgentForm::Mobile)
        }
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/{major}.0.0.0 \
             Mobile/15E148 Safari/604.1"
        ),
    }
}

/// A Microsoft Edge user agent: the Chromium one with Edge's own `Edg/` token
/// after Safari's, as Edge sends it.
#[must_use]
pub fn edge_user_agent(platform: &str, major: u32) -> String {
    format!(
        "{} Edg/{major}.0.0.0",
        chromium_user_agent(platform, major, UserAgentForm::Desktop)
    )
}

/// A realistic Microsoft Edge user agent string for `os` and `major`.
///
/// Uses `Edg/` on desktop platforms, `EdgA/` on Android, and `EdgiOS/` on iOS.
#[must_use]
pub fn edge_user_agent_for_os(os: OsType, major: u32) -> String {
    match os {
        OsType::Windows => edge_user_agent("Windows NT 10.0; Win64; x64", major),
        OsType::Macos => edge_user_agent("Macintosh; Intel Mac OS X 10_15_7", major),
        OsType::Linux => edge_user_agent("X11; Linux x86_64", major),
        OsType::Android => format!(
            "{} EdgA/{major}.0.0.0",
            chromium_user_agent("Linux; Android 10; K", major, UserAgentForm::Mobile)
        ),
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) EdgiOS/{major}.0.0.0 \
             Mobile/15E148 Safari/605.1.15"
        ),
    }
}

/// A realistic Mozilla Firefox user agent string for `os` and `major`.
///
/// Desktop Firefox uses Gecko's frozen `Gecko/20100101` build token; Android
/// Firefox mirrors `{major}.0` in the Gecko token; iOS Firefox renders under
/// WebKit with `FxiOS/{major}.0`.
#[must_use]
pub fn firefox_user_agent(os: OsType, major: u32) -> String {
    match os {
        OsType::Windows => format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        ),
        OsType::Macos => format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        ),
        OsType::Linux => format!(
            "Mozilla/5.0 (X11; Linux x86_64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        ),
        OsType::Android => format!(
            "Mozilla/5.0 (Android 14; Mobile; rv:{major}.0) Gecko/{major}.0 Firefox/{major}.0"
        ),
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/{major}.0 \
             Mobile/15E148 Safari/605.1.15"
        ),
    }
}

/// The `navigator.oscpu` string Firefox reports on `os`, or `None` on iOS
/// (where Firefox uses WebKit and `navigator.oscpu` is `undefined`).
#[must_use]
pub const fn gecko_oscpu(os: OsType) -> Option<&'static str> {
    match os {
        OsType::Windows => Some("Windows NT 10.0; Win64; x64"),
        OsType::Macos => Some("Intel Mac OS X 10.15"),
        OsType::Linux => Some("Linux x86_64"),
        OsType::Android => Some("Linux aarch64"),
        OsType::Ios => None,
    }
}

/// The frozen `navigator.buildID` reported by desktop and Android Firefox.
///
/// Firefox froze `navigator.buildID` to `"20181001000000"` in Firefox 64 to
/// prevent fingerprinting of exact build timestamps.
#[must_use]
pub const fn gecko_build_id() -> &'static str {
    "20181001000000"
}

/// Realistic macOS desktop Safari user agent string.
#[must_use]
pub fn safari_macos_user_agent() -> String {
    format!(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Version/{PRESET_SAFARI_VERSION} Safari/605.1.15"
    )
}

/// Realistic iOS Mobile Safari user agent string.
#[must_use]
pub fn safari_ios_user_agent() -> String {
    format!(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 \
         (KHTML, like Gecko) Version/{PRESET_SAFARI_VERSION} Mobile/15E148 Safari/604.1"
    )
}

/// A Brave user agent: Brave mirrors Chrome's frozen user-agent string to avoid
/// extra entropy in HTTP requests.
#[must_use]
pub fn brave_user_agent(platform: &str, major: u32) -> String {
    chromium_user_agent(platform, major, UserAgentForm::Desktop)
}

/// A realistic Brave user agent string for `os` and `major`.
#[must_use]
pub fn brave_user_agent_for_os(os: OsType, major: u32) -> String {
    chromium_user_agent_for_os(os, major)
}

/// An Opera user agent: Chromium's frozen user agent with Opera's `OPR/` token.
#[must_use]
pub fn opera_user_agent(platform: &str, chrome_major: u32, opera_major: u32) -> String {
    format!(
        "{} OPR/{opera_major}.0.0.0",
        chromium_user_agent(platform, chrome_major, UserAgentForm::Desktop)
    )
}

/// A realistic Opera user agent string for `os`, `chrome_major`, and `opera_major`.
#[must_use]
pub fn opera_user_agent_for_os(os: OsType, chrome_major: u32, opera_major: u32) -> String {
    match os {
        OsType::Windows => {
            opera_user_agent("Windows NT 10.0; Win64; x64", chrome_major, opera_major)
        }
        OsType::Macos => opera_user_agent(
            "Macintosh; Intel Mac OS X 10_15_7",
            chrome_major,
            opera_major,
        ),
        OsType::Linux => opera_user_agent("X11; Linux x86_64", chrome_major, opera_major),
        OsType::Android => format!(
            "{} OPR/{opera_major}.0.0.0",
            chromium_user_agent("Linux; Android 10; K", chrome_major, UserAgentForm::Mobile)
        ),
        OsType::Ios => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) \
             AppleWebKit/605.1.15 (KHTML, like Gecko) OPT/{opera_major}.0.0.0 \
             Mobile/15E148 Safari/605.1.15"
        ),
    }
}

/// A Vivaldi user agent (frozen Chromium format matching modern Vivaldi defaults).
#[must_use]
pub fn vivaldi_user_agent(platform: &str, major: u32) -> String {
    chromium_user_agent(platform, major, UserAgentForm::Desktop)
}

/// A realistic Vivaldi user agent string for `os` and `major`.
#[must_use]
pub fn vivaldi_user_agent_for_os(os: OsType, major: u32) -> String {
    chromium_user_agent_for_os(os, major)
}

/// The Client Hints of a Microsoft Edge release.
///
/// Edge builds its brand list the way Chromium does, and names itself
/// `Microsoft Edge` where Chrome names itself `Google Chrome`, so this is
/// [`chromium_hints`] with that one brand renamed and in the same position. The
/// full versions are `{major}.0.0.0`: [`KNOWN_FULL_VERSIONS`](super::catalog::KNOWN_FULL_VERSIONS) holds Chrome
/// builds, and Edge's own build numbers differ from them. The caller fills in
/// the platform fields.
#[must_use]
pub fn edge_hints(major: u32) -> ClientHints {
    let full_version = format!("{major}.0.0.0");
    chromium_brand_hints(
        major,
        "Microsoft Edge",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

/// The Client Hints of a Brave release.
///
/// Brave keeps Chrome's Chromium version and GREASE order while replacing
/// `Google Chrome` with `Brave`. The caller fills in the platform fields.
#[must_use]
pub fn brave_hints(major: u32) -> ClientHints {
    let full_version = full_version_of(major);
    chromium_brand_hints(
        major,
        "Brave",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

/// The Client Hints of a Vivaldi release.
///
/// Vivaldi keeps Chrome's Chromium version and GREASE order while exposing
/// `Vivaldi` alongside `Chromium`. The caller fills in the platform fields.
#[must_use]
pub fn vivaldi_hints(major: u32) -> ClientHints {
    let full_version = full_version_of(major);
    chromium_brand_hints(
        major,
        "Vivaldi",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

/// The Client Hints of an Opera release.
///
/// Opera exposes `Opera` at `opera_major` alongside `Chromium` at
/// `chrome_major` in the GREASE slot layout. The caller fills in the platform
/// fields.
#[must_use]
pub fn opera_hints(chrome_major: u32, opera_major: u32) -> ClientHints {
    let chrome_full = full_version_of(chrome_major);
    let opera_full = format!("{opera_major}.0.0.0");
    chromium_brand_hints(
        chrome_major,
        "Opera",
        opera_major,
        chrome_major,
        &opera_full,
        &chrome_full,
        &chrome_full,
    )
}

/// The characters Chromium picks from to word its decoy ("GREASE") brand.
const GREASE_CHARS: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];

/// The versions Chromium gives its decoy brand.
const GREASE_VERSIONS: [&str; 3] = ["8", "99", "24"];

/// The orders Chromium lists its three brands in, as the position of the decoy,
/// `Chromium` and `Google Chrome` in turn.
const BRAND_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// The full version Chrome `major` reports in its high-entropy hints: the row
/// of [`KNOWN_FULL_VERSIONS`](super::catalog::KNOWN_FULL_VERSIONS), else `{major}.0.0.0` for a major the table does
/// not know.
fn full_version_of(major: u32) -> String {
    known_full_version(major).map_or_else(
        || format!("{major}.0.0.0"),
        |row| row.full_version.to_owned(),
    )
}

/// The brand lists and full version of a Chromium release, built the way
/// Chromium builds them: a decoy brand whose wording, version and position are
/// all derived from the major version. The caller fills in the platform fields.
///
/// The full versions (`uaFullVersion` and the `fullVersionList` entries of
/// Chromium and Google Chrome) are the real build in [`KNOWN_FULL_VERSIONS`](super::catalog::KNOWN_FULL_VERSIONS)
/// when the table has the major, and `{major}.0.0.0` otherwise; the decoy's
/// full version is always `{version}.0.0.0`, as Chrome sends it.
pub(in crate::identity::fingerprint) fn chromium_brand_hints(
    seed_major: u32,
    brand_name: &str,
    brand_major: u32,
    chromium_major: u32,
    brand_full_version: &str,
    chromium_full_version: &str,
    ua_full_version: &str,
) -> ClientHints {
    let seed = usize::try_from(seed_major).unwrap_or_default();
    let decoy = format!(
        "Not{}A{}Brand",
        GREASE_CHARS[seed % GREASE_CHARS.len()],
        GREASE_CHARS[(seed + 1) % GREASE_CHARS.len()]
    );
    let decoy_version = GREASE_VERSIONS[seed % GREASE_VERSIONS.len()];
    let order = BRAND_ORDERS[seed % BRAND_ORDERS.len()];

    let list = |decoy_ver: &str, chromium_ver: &str, brand_ver: &str| {
        let mut slots: [Option<BrandVersion>; 3] = [None, None, None];
        for (brand, slot) in [
            BrandVersion::new(decoy.as_str(), decoy_ver),
            BrandVersion::new("Chromium", chromium_ver),
            BrandVersion::new(brand_name, brand_ver),
        ]
        .into_iter()
        .zip(order)
        {
            slots[slot] = Some(brand);
        }
        slots.into_iter().flatten().collect::<Vec<_>>()
    };

    let decoy_full = format!("{decoy_version}.0.0.0");
    ClientHints {
        brands: list(
            decoy_version,
            &chromium_major.to_string(),
            &brand_major.to_string(),
        ),
        full_version_list: list(&decoy_full, chromium_full_version, brand_full_version),
        ua_full_version: ua_full_version.to_owned(),
        form_factors: vec!["Desktop".to_owned()],
        ..ClientHints::default()
    }
}

/// The brand lists and full version of a Chromium release, built the way
/// Chromium builds them: a decoy brand whose wording, version and position are
/// all derived from the major version. The caller fills in the platform fields.
///
/// The full versions (`uaFullVersion` and the `fullVersionList` entries of
/// Chromium and Google Chrome) are the real build in [`KNOWN_FULL_VERSIONS`](super::catalog::KNOWN_FULL_VERSIONS)
/// when the table has the major, and `{major}.0.0.0` otherwise; the decoy's
/// full version is always `{version}.0.0.0`, as Chrome sends it.
#[must_use]
pub fn chromium_hints(major: u32) -> ClientHints {
    let full_version = full_version_of(major);
    chromium_brand_hints(
        major,
        "Google Chrome",
        major,
        major,
        &full_version,
        &full_version,
        &full_version,
    )
}

/// Builds core high-entropy [`ClientHints`] for a specific `os`, [`BrowserBrand`], and `major`.
#[must_use]
pub(crate) fn client_hints_for_brand(os: OsType, brand: BrowserBrand, major: u32) -> ClientHints {
    let (arch, bitness, model, platform, platform_version, mobile) = match os {
        OsType::Macos => ("arm", "64", "", "macOS", "27.0.1", false),
        OsType::Linux => ("x86", "64", "", "Linux", "6.8.0", false),
        OsType::Android => ("", "", "Pixel 8", "Android", "14.0.0", true),
        OsType::Ios => ("arm", "64", "iPhone", "iOS", "26.0", true),
        _ => ("x86", "64", "", "Windows", "15.0.0", false),
    };

    let mut hints = match brand {
        BrowserBrand::Edge => edge_hints(major),
        BrowserBrand::Brave => brave_hints(major),
        BrowserBrand::Opera => opera_hints(major, PRESET_OPERA_MAJOR),
        BrowserBrand::Vivaldi => vivaldi_hints(major),
        _ => chromium_hints(major),
    };

    if brand != BrowserBrand::Edge
        && hints.ua_full_version.ends_with(".0.0.0")
        && let Some(known) = known_full_version(major)
    {
        known.full_version.clone_into(&mut hints.ua_full_version);
    }

    hints.architecture = arch.to_owned();
    hints.bitness = bitness.to_owned();
    hints.model = model.to_owned();
    hints.platform = platform.to_owned();
    hints.platform_version = platform_version.to_owned();
    hints.mobile = mobile;
    hints.wow64 = false;
    hints.form_factors = vec![if mobile { "Mobile" } else { "Desktop" }.to_owned()];
    hints
}
