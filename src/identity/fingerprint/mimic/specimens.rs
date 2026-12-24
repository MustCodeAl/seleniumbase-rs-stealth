use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

use super::super::catalog::{
    AndroidDevice, BUILDS, Brand, CHROMIUM_VENDOR, MACHINES, MachineRow, NamedMachine, PLACES,
    RegionRow, SAFARI_VENDOR, Screen,
};
use super::super::randomize;
use super::super::settings::WebGl;
use super::super::{BrowserBrand, BrowserType, ClientHints, OsType};
use super::metadata::{Provenance, UnknownSpecimen};
use super::recording::RecordedRendering;

/// A browser release on one system family, such as `chrome-156-windows`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Build(pub(crate) &'static str);

/// A device model, such as `macbook-13-m1` or `windows-uhd-620`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Machine(pub(crate) &'static str);

/// A locale with its city, such as `de-de-berlin`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Place(pub(crate) &'static str);

/// Shipped rendering specimen identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum RenderingId {
    Chrome159MacosAarch64,
}

/// One build on one machine, recorded: what the reference drawings return there.
///
/// Ships captured hardware/browser recordings such as `chrome-159-macos-aarch64`,
/// exposed via [`Rendering::all`], [`Rendering::named`], and [`Rendering::recording`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rendering(pub(crate) RenderingId);

static CHROME_159_MACOS_AARCH64_RECORDING: LazyLock<RecordedRendering> = LazyLock::new(|| {
    const RAW: &str = include_str!("../recordings/chrome-159-macos-aarch64.json");
    #[expect(
        clippy::expect_used,
        reason = "bundled chrome-159-macos-aarch64 recording JSON is embedded via include_str! and validated by unit tests"
    )]
    RecordedRendering::from_json(RAW)
        .expect("bundled chrome-159-macos-aarch64 recording JSON must be valid")
});

static DYNAMIC_BUILDS: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

impl Build {
    /// Looks up a browser build by name.
    ///
    /// Accepts shipped catalogue builds as well as dynamic builds for any Chrome, Edge,
    /// Firefox, Brave, Vivaldi, or Opera major version on any supported operating system
    /// (e.g. `chrome-160-windows`, `chrome-165-macos`, `firefox-150-linux`).
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known build release or valid pattern.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        const DYNAMIC_BUILD_SEGMENT_COUNT: usize = 3;
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == name) {
            return Ok(Self(&build.name));
        }
        let parts: Vec<&str> = name.split('-').collect();
        if parts.len() == DYNAMIC_BUILD_SEGMENT_COUNT {
            let (brand_str, major_str, os_str) = (parts[0], parts[1], parts[2]);
            let valid_brand = matches!(
                brand_str,
                "chrome" | "edge" | "firefox" | "brave" | "vivaldi" | "opera"
            );
            let valid_os = matches!(os_str, "windows" | "macos" | "linux" | "android");
            if valid_brand && valid_os && major_str.parse::<u32>().is_ok_and(|major| major > 0) {
                if let Ok(mut cache) = DYNAMIC_BUILDS.lock() {
                    if let Some(&existing) = cache.iter().find(|&&s| s == name) {
                        return Ok(Self(existing));
                    }
                    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
                    cache.push(leaked);
                    return Ok(Self(leaked));
                }
                let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
                return Ok(Self(leaked));
            }
        }
        Err(UnknownSpecimen::for_kind(
            name,
            "build",
            BUILDS.iter().map(|b| b.name.as_str()),
        ))
    }

    /// Every known browser build.
    pub fn all() -> impl Iterator<Item = Self> {
        BUILDS.iter().map(|b| Self(&b.name))
    }

    /// The name of this build.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    /// The browser engine this build claims.
    #[must_use]
    pub fn browser(self) -> BrowserType {
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            match build.brand {
                Brand::Chrome | Brand::Edge => BrowserType::Chromium,
                Brand::Safari => BrowserType::MobileSafari,
            }
        } else if self.0.starts_with("safari-") {
            BrowserType::MobileSafari
        } else if self.0.starts_with("firefox-") {
            BrowserType::Firefox
        } else {
            BrowserType::Chromium
        }
    }

    /// The operating system this build runs on.
    #[must_use]
    pub fn os(self) -> OsType {
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            build.os
        } else if let Some(os_part) = self.0.split('-').nth(2) {
            match os_part {
                "windows" => OsType::Windows,
                "macos" => OsType::Macos,
                "linux" => OsType::Linux,
                "android" => OsType::Android,
                _ => OsType::Windows,
            }
        } else {
            OsType::Windows
        }
    }

    /// The major version (e.g. 157 for Chrome, 18 or 26 for Safari).
    #[must_use]
    pub fn major(self) -> u32 {
        const FALLBACK_BUILD_MAJOR: u32 = 157;
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            build.major
        } else {
            self.0
                .split('-')
                .nth(1)
                .and_then(|part| part.parse().ok())
                .unwrap_or(FALLBACK_BUILD_MAJOR)
        }
    }

    pub(crate) fn brand(self) -> BrowserBrand {
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == self.0) {
            match build.brand {
                Brand::Chrome => BrowserBrand::Chrome,
                Brand::Edge => BrowserBrand::Edge,
                Brand::Safari => BrowserBrand::Safari,
            }
        } else if self.0.starts_with("edge-") {
            BrowserBrand::Edge
        } else if self.0.starts_with("brave-") {
            BrowserBrand::Brave
        } else if self.0.starts_with("opera-") {
            BrowserBrand::Opera
        } else if self.0.starts_with("vivaldi-") {
            BrowserBrand::Vivaldi
        } else if self.0.starts_with("firefox-") {
            BrowserBrand::Firefox
        } else if self.0.starts_with("safari-") {
            BrowserBrand::Safari
        } else {
            BrowserBrand::Chrome
        }
    }

    pub(crate) fn core_major(self) -> Option<u32> {
        match self.brand() {
            BrowserBrand::Safari => None,
            BrowserBrand::Opera => Some(opera_majors(self.os(), self.major()).0),
            _ => Some(self.major()),
        }
    }

    pub(crate) fn user_agent(self) -> String {
        if let Some((version, os_token)) = BUILDS
            .iter()
            .find(|entry| entry.name == self.0)
            .and_then(|entry| entry.safari)
        {
            return format!(
                "Mozilla/5.0 (iPhone; CPU iPhone OS {os_token} like Mac OS X) \
                 AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} \
                 Mobile/15E148 Safari/604.1"
            );
        }
        let os = self.os();
        let major = self.major();
        match self.brand() {
            BrowserBrand::Chrome => randomize::chromium_user_agent_for_os(os, major),
            BrowserBrand::Edge => randomize::edge_user_agent_for_os(os, major),
            BrowserBrand::Brave => randomize::brave_user_agent_for_os(os, major),
            BrowserBrand::Opera => {
                let (chrome_major, opera_major) = opera_majors(os, major);
                randomize::opera_user_agent_for_os(os, chrome_major, opera_major)
            }
            BrowserBrand::Vivaldi => randomize::vivaldi_user_agent_for_os(os, major),
            BrowserBrand::Firefox => randomize::firefox_user_agent(os, major),
            BrowserBrand::Safari => {
                if os == OsType::Ios {
                    randomize::safari_ios_user_agent()
                } else {
                    randomize::safari_macos_user_agent()
                }
            }
        }
    }

    pub(crate) fn vendor(self) -> &'static str {
        match self.brand() {
            BrowserBrand::Firefox => "",
            BrowserBrand::Safari => SAFARI_VENDOR,
            _ if self.os() == OsType::Ios => SAFARI_VENDOR,
            _ => CHROMIUM_VENDOR,
        }
    }

    pub(crate) fn product_sub(self) -> &'static str {
        match self.brand() {
            BrowserBrand::Firefox => "20100101",
            _ => "20030107",
        }
    }

    pub(crate) fn client_hints(self, machine: Option<Machine>) -> Option<ClientHints> {
        let os = self.os();
        if !self.browser().is_chromium() || os == OsType::Ios {
            return None;
        }
        let brand = self.brand();
        let mut hints = match brand {
            BrowserBrand::Opera => {
                let (chrome_major, opera_major) = opera_majors(os, self.major());
                let mut base = randomize::opera_hints(chrome_major, opera_major);
                let template = super::super::model::user_agents::client_hints_for_brand(
                    os,
                    brand,
                    chrome_major,
                );
                base.platform = template.platform;
                base.platform_version = template.platform_version;
                base.architecture = template.architecture;
                base.bitness = template.bitness;
                base.model = template.model;
                base.mobile = template.mobile;
                base.form_factors = template.form_factors;
                base
            }
            _ => super::super::model::user_agents::client_hints_for_brand(os, brand, self.major()),
        };
        if os == OsType::Android
            && let Some(device) = machine.and_then(Machine::android_device)
        {
            hints.model = device.model.to_owned();
            hints.platform_version = device.android.to_owned();
        }
        Some(hints)
    }
}

const fn opera_majors(os: OsType, major: u32) -> (u32, u32) {
    const OPERA_CHROMIUM_OFFSET: u32 = 16;
    const OPERA_ANDROID_102_CHROMIUM: u32 = 152;
    const MIN_CHROMIUM_ERA_MAJOR: u32 = 150;
    match (os, major) {
        (OsType::Android, 102) => (OPERA_ANDROID_102_CHROMIUM, 102),
        (_, m) if m < MIN_CHROMIUM_ERA_MAJOR => (m.saturating_add(OPERA_CHROMIUM_OFFSET), m),
        (_, m) => (m, m.saturating_sub(OPERA_CHROMIUM_OFFSET)),
    }
}

impl fmt::Display for Build {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Build {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Machine {
    /// Looks up a machine model or graphics adapter by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known machine.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        MACHINES
            .iter()
            .find(|m| m.name == name)
            .map(|m| Self(&m.name))
            .ok_or_else(|| {
                UnknownSpecimen::for_kind(name, "machine", MACHINES.iter().map(|m| m.name.as_str()))
            })
    }

    /// Every known machine.
    pub fn all() -> impl Iterator<Item = Self> {
        MACHINES.iter().map(|m| Self(&m.name))
    }

    /// The name of this machine.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    #[expect(
        clippy::expect_used,
        reason = "Machine::0 is only constructed from entries in the static MACHINES table"
    )]
    fn row(self) -> &'static NamedMachine {
        MACHINES
            .iter()
            .find(|m| m.name == self.0)
            .expect("static machine must exist")
    }

    /// The operating system this machine runs.
    #[must_use]
    pub fn os(self) -> OsType {
        match self.row().row {
            MachineRow::Pc(os, _) => os,
            MachineRow::Mac(_) => OsType::Macos,
            MachineRow::Android(_) => OsType::Android,
            MachineRow::Iphone(_) => OsType::Ios,
        }
    }

    /// The unmasked WebGL vendor and renderer this machine reports.
    #[must_use]
    pub fn webgl(self) -> WebGl {
        self.row().row.webgl()
    }

    pub(crate) fn cores(self) -> u32 {
        const ANDROID_CORES: u32 = 8;
        const IPHONE_CORES: u32 = 6;
        match self.row().row {
            MachineRow::Pc(_, adapter) => adapter.tier.spec().cores[0],
            MachineRow::Mac(model) => model.cores,
            MachineRow::Android(_) => ANDROID_CORES,
            MachineRow::Iphone(_) => IPHONE_CORES,
        }
    }

    pub(crate) fn device_memory(self) -> Option<f64> {
        const CHROMIUM_CAP_MEMORY_GB: f64 = 8.0;
        match self.row().row {
            MachineRow::Pc(_, adapter) => Some(adapter.tier.spec().memory_gb[0]),
            MachineRow::Mac(_) | MachineRow::Android(_) => Some(CHROMIUM_CAP_MEMORY_GB),
            MachineRow::Iphone(_) => None,
        }
    }

    pub(crate) fn touch_points(self) -> u32 {
        if self.os().is_mobile() {
            super::super::settings::MOBILE_TOUCH_POINTS
        } else {
            0
        }
    }

    pub(in crate::identity::fingerprint) fn screen(self) -> Screen {
        match self.row().row {
            MachineRow::Pc(OsType::Windows, adapter) => adapter.tier.spec().windows_screens[0],
            MachineRow::Pc(_, adapter) => adapter.tier.spec().linux_screens[0],
            MachineRow::Mac(model) => model.screen,
            MachineRow::Android(device) => device.screen,
            MachineRow::Iphone(iphone) => iphone.screen,
        }
    }

    pub(crate) fn color_depth(self) -> u32 {
        const RETINA_BITS: u32 = 30;
        const STANDARD_BITS: u32 = 24;
        match self.row().row {
            MachineRow::Mac(model) if model.screen.pixel_ratio >= 2.0 => RETINA_BITS,
            _ => STANDARD_BITS,
        }
    }

    pub(in crate::identity::fingerprint) fn android_device(self) -> Option<&'static AndroidDevice> {
        match self.row().row {
            MachineRow::Android(device) => Some(device),
            _ => None,
        }
    }
}

impl fmt::Display for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Machine {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Place {
    /// Looks up a place by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known place.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        PLACES
            .iter()
            .find(|p| p.0 == name)
            .map(|p| Self(&p.0))
            .ok_or_else(|| {
                UnknownSpecimen::for_kind(name, "place", PLACES.iter().map(|p| p.0.as_str()))
            })
    }

    /// Every known place.
    pub fn all() -> impl Iterator<Item = Self> {
        PLACES.iter().map(|p| Self(&p.0))
    }

    /// The name of this place.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    #[expect(
        clippy::expect_used,
        reason = "Place::0 is only constructed from entries in the static PLACES table"
    )]
    pub(crate) fn region(self) -> &'static RegionRow {
        PLACES
            .iter()
            .find(|(name, _)| name == self.0)
            .map(|(_, row)| *row)
            .expect("static place must exist")
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Place {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}

impl Rendering {
    /// Looks up a recorded rendering by name.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSpecimen`] if `name` is not a known rendering.
    pub fn named(name: &str) -> Result<Self, UnknownSpecimen> {
        match name {
            "chrome-159-macos-aarch64" | "macos-aarch64" => {
                Ok(Self(RenderingId::Chrome159MacosAarch64))
            }
            _ => Err(UnknownSpecimen::for_kind(
                name,
                "rendering",
                Self::all().map(Self::name),
            )),
        }
    }

    /// Every shipped rendering.
    pub fn all() -> impl Iterator<Item = Self> {
        std::iter::once(Self(RenderingId::Chrome159MacosAarch64))
    }

    /// The name of this rendering.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {
            RenderingId::Chrome159MacosAarch64 => "chrome-159-macos-aarch64",
        }
    }

    /// The build of this rendering.
    #[must_use]
    pub const fn build(self) -> Build {
        match self.0 {
            RenderingId::Chrome159MacosAarch64 => Build("chrome-159-macos"),
        }
    }

    /// The machine of this rendering.
    #[must_use]
    pub const fn machine(self) -> Machine {
        match self.0 {
            RenderingId::Chrome159MacosAarch64 => Machine("macbook-13-m1"),
        }
    }

    /// The provenance record for this rendering.
    #[must_use]
    pub fn provenance(self) -> &'static Provenance {
        &self.recording().provenance
    }

    /// The full recorded rendering payload captured from a real browser.
    #[must_use]
    pub fn recording(&self) -> &'static RecordedRendering {
        match self.0 {
            RenderingId::Chrome159MacosAarch64 => &CHROME_159_MACOS_AARCH64_RECORDING,
        }
    }
}

impl fmt::Display for Rendering {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Rendering {
    type Err = UnknownSpecimen;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::named(s)
    }
}
