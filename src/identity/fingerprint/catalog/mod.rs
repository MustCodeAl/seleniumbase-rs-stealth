//! Static hardware, OS, GPU, and locale lookup tables for deterministic
//! offline fingerprint synthesis and measured wire specs.
//!
//! Live browser sessions should not stay pinned to these offline snapshot
//! majors: use [`super::Fingerprint::align_to_browser_version`] (or
//! [`super::Fingerprint::align_to_major`]) and the automatic live-version sync
//! in `StealthLaunchHook` / `CdpSession` so live sessions adapt to the running
//! browser binary's actual version (including future Chrome, Edge, and Firefox
//! majors).

use super::OsType;

mod machines;
mod regions;

pub(super) use machines::{
    ANDROID_DEVICES, AndroidDevice, IPHONE_SCREENS, LINUX_ADAPTERS, MAC_MODELS, MACBOOK_13_M1,
    MACHINES, MachineRow, Screen, TierSpec, WINDOWS_ADAPTERS, apple_graphics, direct_graphics,
    linux_graphics, linux_preset_webgl, macos_webgl, pc_graphics,
};
#[cfg(test)]
pub(super) use machines::{ENTRY, HIGH, MID};
#[cfg(feature = "network-spec")]
pub(crate) use regions::jittered_coordinates;
pub use regions::{LOCALES, Locale, locale_of_timezone};
#[cfg(test)]
pub(super) use regions::{
    MAX_ACCURACY_METRES, MIN_ACCURACY_METRES, POSITION_JITTER_DEGREES, RANDOM_REGION_COUNT,
};
pub(super) use regions::{
    PLACES, Position, REGION_TABLE, REGIONS, region_by_tag, region_of_timezone,
};
pub(crate) use regions::{RegionRow, accept_language_list_of};

/// The Chromium major versions a generated identity may claim: the recent
/// stable releases. Refresh with each Chromium release, together with
/// [`KNOWN_FULL_VERSIONS`], which must hold a row for every major listed here.
///
/// A repeated major weights the draw: on 2026-12-11 Chrome for Testing's Stable was
/// 159.0.8154.59 (verified via `versionhistory.googleapis.com` and `last-known-good-versions.json`),
/// so 159 gets six draws in twelve, 158 three, 157 two, and 156 one, as real visitors spread over
/// recent releases.
/// Earlier (2026-10-15) Google's Chrome version history
/// (`versionhistory.googleapis.com`, stable channel, `mac` and `win64`) served
/// 155 to everyone and 156.0.8078.35 to an early 0.5 %; 154 is the release
/// before them.
pub(super) const CHROMIUM_MAJORS: [u32; 12] =
    [156, 157, 157, 158, 158, 158, 159, 159, 159, 159, 159, 159];

/// The current stable Chromium major in the offline synthesis tables (Chrome
/// for Testing last-known-good, 2026-12-11). Live browser sessions adapt to
/// the running binary via `Browser.getVersion` and
/// [`super::Fingerprint::align_to_browser_version`] instead of pinning to this
/// constant. The next offline table bump updates this constant, the private
/// `CHROMIUM_MAJORS` table and a new row in [`KNOWN_FULL_VERSIONS`]; a test
/// fails while the table is older.
pub const CURRENT_STABLE_MAJOR: u32 = 159;

/// The Chromium major the fixed presets ([`Fingerprint::windows_desktop`](crate::identity::Fingerprint::windows_desktop) and
/// the others) claim: the newest of the majors a generated identity may claim.
pub const PRESET_CHROMIUM_MAJOR: u32 = CHROMIUM_MAJORS[CHROMIUM_MAJORS.len() - 1];

/// Where a row of [`KNOWN_FULL_VERSIONS`] comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FullVersionSource {
    /// Read from `navigator.userAgentData.getHighEntropyValues` of the branded
    /// Google Chrome installed on the Mac the table was written on, by the
    /// ignored test `tests/client_hints_chrome.rs`.
    MeasuredOnMac,
    /// A build Google's Chrome version history lists on the stable channel for
    /// `mac` and `win64` (`versionhistory.googleapis.com`); not run here.
    GooglePublished,
}

/// A Chromium release whose full version is known, so the high-entropy Client
/// Hints (`uaFullVersion`, `fullVersionList`) can name a real build instead of
/// the `{major}.0.0.0` of the frozen user agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownFullVersion {
    /// The major version, such as `155`.
    pub major: u32,
    /// The full version Chrome reports, such as `155.0.8059.40`.
    pub full_version: &'static str,
    /// Whether the version was measured here or taken from Google's releases.
    pub source: FullVersionSource,
}

/// One known full version per Chromium major, newest last. Chrome builds
/// differ a little between platforms and over a release's life (Google served
/// 155.0.8059.85 from 2026-10-15); one real build per major is far closer to
/// what a real browser reports than `{major}.0.0.0`.
///
/// Provenance by major version:
/// - `154`: Google version history, stable channel, read 2026-10-15.
/// - `155`: Chrome 155.0.8059.40 on macOS 27.0.1 (build 26A434), measured 2026-10-15 with `client_hints_chrome`.
/// - `156`: Google version history, stable channel, read 2026-10-15 (initial 0.5% rollout on `mac` and `win64`).
/// - `157`: Chrome 157.0.8103.39 on macOS, measured 2026-11-07.
/// - `158` and `159`: Chrome for Testing / versionhistory.googleapis.com stable channel, read 2026-12-11.
pub const KNOWN_FULL_VERSIONS: [KnownFullVersion; 6] = [
    KnownFullVersion {
        major: 154,
        full_version: "154.0.8037.100",
        source: FullVersionSource::GooglePublished,
    },
    KnownFullVersion {
        major: 155,
        full_version: "155.0.8059.40",
        source: FullVersionSource::MeasuredOnMac,
    },
    KnownFullVersion {
        major: 156,
        full_version: "156.0.8078.35",
        source: FullVersionSource::GooglePublished,
    },
    KnownFullVersion {
        major: 157,
        full_version: "157.0.8103.39",
        source: FullVersionSource::MeasuredOnMac,
    },
    KnownFullVersion {
        major: 158,
        full_version: "158.0.8127.110",
        source: FullVersionSource::GooglePublished,
    },
    KnownFullVersion {
        major: 159,
        full_version: "159.0.8154.59",
        source: FullVersionSource::GooglePublished,
    },
];

/// The known full version of Chromium `major`, if [`KNOWN_FULL_VERSIONS`] has one.
#[must_use]
pub fn known_full_version(major: u32) -> Option<&'static KnownFullVersion> {
    KNOWN_FULL_VERSIONS.iter().find(|row| row.major == major)
}

/// Mobile Safari releases a generated iPhone identity may claim, each with the
/// iOS version its user agent names (`CPU iPhone OS 18_5`).
///
/// Up to Safari 18 the two agree. Safari 26 freezes the OS token: WebKit bug
/// 298717 (<https://bugs.webkit.org/show_bug.cgi?id=298717>, 2025-09-11) shows
/// Safari on iOS 26.0 sending `CPU iPhone OS 18_6 like Mac OS X` with
/// `Version/26.0`, and a WebKit engineer answers that the value is
/// "intentionally not 26" and stays frozen. The same reply says it was unclear
/// whether the frozen value is 18.6, 18.6.2 or 18.7, and nothing here could
/// read a later Safari on an iPhone (no Xcode simulator on this Mac), so Safari
/// 26.1 and later, and Safari 27, are not listed.
pub(super) const MOBILE_SAFARI_VERSIONS: [(&str, &str); 4] = [
    ("18.1", "18_1"),
    ("18.3.1", "18_3_1"),
    ("18.5", "18_5"),
    ("26.0", "18_6"),
];

/// `navigator.vendor` of every Chromium browser.
pub(super) const CHROMIUM_VENDOR: &str = "Google Inc.";

/// `navigator.vendor` of Safari.
pub(super) const SAFARI_VENDOR: &str = "Apple Computer, Inc.";

/// The default audio sample rate in Hz for the operating system persona.
#[must_use]
pub(crate) const fn audio_sample_rate_for(os: OsType) -> u32 {
    match os {
        OsType::Macos | OsType::Ios => 48000,
        OsType::Windows => 48000,
        OsType::Linux | OsType::Android => 44100,
    }
}

/// The brand of a named build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Brand {
    Chrome,
    Edge,
    Safari,
}

/// A named browser build.
#[derive(Debug)]
pub(super) struct NamedBuild {
    pub(super) name: String,
    pub(super) brand: Brand,
    pub(super) major: u32,
    pub(super) os: OsType,
    /// Safari only: (version, the iOS token of its user agent), a row of MOBILE_SAFARI_VERSIONS.
    pub(super) safari: Option<(&'static str, &'static str)>,
}

pub(super) static BUILDS: std::sync::LazyLock<Vec<NamedBuild>> = std::sync::LazyLock::new(|| {
    let mut builds = Vec::with_capacity(24);
    let majors: Vec<u32> = KNOWN_FULL_VERSIONS.iter().map(|row| row.major).collect();
    for &major in &majors {
        for &os in &[
            OsType::Windows,
            OsType::Macos,
            OsType::Linux,
            OsType::Android,
        ] {
            let os_str = match os {
                OsType::Windows => "windows",
                OsType::Macos => "macos",
                OsType::Linux => "linux",
                OsType::Android => "android",
                OsType::Ios => "ios",
            };
            builds.push(NamedBuild {
                name: format!("chrome-{major}-{os_str}"),
                brand: Brand::Chrome,
                major,
                os,
                safari: None,
            });
        }
    }
    for &major in &majors {
        builds.push(NamedBuild {
            name: format!("edge-{major}-windows"),
            brand: Brand::Edge,
            major,
            os: OsType::Windows,
            safari: None,
        });
    }
    for &(ver, token) in &MOBILE_SAFARI_VERSIONS {
        let slug = ver.replace('.', "-");
        let major: u32 = ver
            .split('.')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(18);
        builds.push(NamedBuild {
            name: format!("safari-{slug}-ios"),
            brand: Brand::Safari,
            major,
            os: OsType::Ios,
            safari: Some((ver, token)),
        });
    }
    builds
});
