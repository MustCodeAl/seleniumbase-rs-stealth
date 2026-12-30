use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::sync::LazyLock;

use super::super::catalog::{
    AndroidDevice, BUILDS, Brand, CHROMIUM_VENDOR, MACBOOK_13_M1, MACHINES, MachineRow, PLACES,
    RegionRow, SAFARI_VENDOR, Screen,
};
use super::super::settings::WebGl;
use super::super::user_agents;
use super::super::{BrowserBrand, BrowserType, ClientHints, OsType};
use super::metadata::{Provenance, UnknownSpecimen};
use super::recording::RecordedRendering;

/// Maximum byte length of an inline dynamic build name (`vivaldi-4294967295-windows` = 26 bytes).
const MAX_INLINE_BUILD_NAME: usize = 32;

/// Backing storage for [`Build`] names: static catalog slice or inline ASCII buffer (no heap leak).
#[derive(Clone, Copy)]
pub(crate) enum BuildName {
    Static(&'static str),
    Inline {
        buf: [u8; MAX_INLINE_BUILD_NAME],
        len: u8,
    },
}

impl BuildName {
    fn from_dynamic(name: &str) -> Option<Self> {
        let bytes = name.as_bytes();
        if bytes.len() > MAX_INLINE_BUILD_NAME {
            return None;
        }
        let len = u8::try_from(bytes.len()).ok()?;
        let mut buf = [0_u8; MAX_INLINE_BUILD_NAME];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self::Inline { buf, len })
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Static(text) => text,
            Self::Inline { buf, len } => {
                std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or_default()
            }
        }
    }
}

/// A browser release on one system family, such as `chrome-156-windows`.
#[derive(Clone, Copy)]
pub struct Build(pub(crate) BuildName);

impl PartialEq for Build {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name()
    }
}

impl Eq for Build {}

impl PartialOrd for Build {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Build {
    fn cmp(&self, other: &Self) -> Ordering {
        self.name().cmp(other.name())
    }
}

impl Hash for Build {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name().hash(state);
    }
}

impl fmt::Debug for Build {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Build").field(&self.name()).finish()
    }
}

/// A device model, such as `macbook-13-m1` or `windows-uhd-620`.
#[derive(Clone, Copy)]
pub struct Machine {
    name: &'static str,
    row: MachineRow,
}

impl PartialEq for Machine {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Machine {}

impl PartialOrd for Machine {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Machine {
    fn cmp(&self, other: &Self) -> Ordering {
        self.name.cmp(other.name)
    }
}

impl Hash for Machine {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl fmt::Debug for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Machine").field(&self.name).finish()
    }
}

/// A locale with its city, such as `de-de-berlin`.
#[derive(Clone, Copy)]
pub struct Place {
    name: &'static str,
    region: &'static RegionRow,
}

impl PartialEq for Place {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Place {}

impl PartialOrd for Place {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Place {
    fn cmp(&self, other: &Self) -> Ordering {
        self.name.cmp(other.name)
    }
}

impl Hash for Place {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Place").field(&self.name).finish()
    }
}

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

static CHROME_159_MACOS_AARCH64_RECORDING: LazyLock<RecordedRendering> =
    LazyLock::new(|| RecordedRendering {
        name: "macos-aarch64".to_owned(),
        build: "chromium-macos-aarch64".to_owned(),
        machine: "macos-aarch64".to_owned(),
        provenance: Provenance {
            recorded: "2026-12-20T02:45:23.911696Z".to_owned(),
            tool: "rendering_recorder_chrome".to_owned(),
            browser: "Chrome/159.0.0.0".to_owned(),
            headless: true,
            host: "macos-aarch64".to_owned(),
        },
        canvas_hash: Some("a2d4d738".to_owned()),
        audio_sum: Some("124.0434748024636".to_owned()),
        webgl_vendor: Some("Google Inc. (Apple)".to_owned()),
        webgl_renderer: Some(
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)".to_owned(),
        ),
        user_agent: Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
                .to_owned(),
        ),
        platform: Some("MacIntel".to_owned()),
    });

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
            return Ok(Self(BuildName::Static(&build.name)));
        }
        let parts: Vec<&str> = name.split('-').collect();
        if parts.len() == DYNAMIC_BUILD_SEGMENT_COUNT {
            let (brand_str, major_str, os_str) = (parts[0], parts[1], parts[2]);
            let valid_brand = matches!(
                brand_str,
                "chrome" | "edge" | "firefox" | "brave" | "vivaldi" | "opera"
            );
            let valid_os = matches!(os_str, "windows" | "macos" | "linux" | "android");
            if valid_brand
                && valid_os
                && major_str.parse::<u32>().is_ok_and(|major| major > 0)
                && let Some(inline) = BuildName::from_dynamic(name)
            {
                return Ok(Self(inline));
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
        BUILDS.iter().map(|b| Self(BuildName::Static(&b.name)))
    }

    /// The name of this build.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.as_str()
    }

    /// The browser engine this build claims.
    #[must_use]
    pub fn browser(self) -> BrowserType {
        let name = self.name();
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == name) {
            match build.brand {
                Brand::Chrome | Brand::Edge => BrowserType::Chromium,
                Brand::Safari => BrowserType::MobileSafari,
            }
        } else if name.starts_with("safari-") {
            BrowserType::MobileSafari
        } else if name.starts_with("firefox-") {
            BrowserType::Firefox
        } else {
            BrowserType::Chromium
        }
    }

    /// The operating system this build runs on.
    #[must_use]
    pub fn os(self) -> OsType {
        let name = self.name();
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == name) {
            build.os
        } else if let Some(os_part) = name.split('-').nth(2) {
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
        let name = self.name();
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == name) {
            build.major
        } else {
            name.split('-')
                .nth(1)
                .and_then(|part| part.parse().ok())
                .unwrap_or(FALLBACK_BUILD_MAJOR)
        }
    }

    pub(crate) fn brand(self) -> BrowserBrand {
        let name = self.name();
        if let Some(build) = BUILDS.iter().find(|entry| entry.name == name) {
            match build.brand {
                Brand::Chrome => BrowserBrand::Chrome,
                Brand::Edge => BrowserBrand::Edge,
                Brand::Safari => BrowserBrand::Safari,
            }
        } else if name.starts_with("edge-") {
            BrowserBrand::Edge
        } else if name.starts_with("brave-") {
            BrowserBrand::Brave
        } else if name.starts_with("opera-") {
            BrowserBrand::Opera
        } else if name.starts_with("vivaldi-") {
            BrowserBrand::Vivaldi
        } else if name.starts_with("firefox-") {
            BrowserBrand::Firefox
        } else if name.starts_with("safari-") {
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
        let name = self.name();
        if let Some((version, os_token)) = BUILDS
            .iter()
            .find(|entry| entry.name == name)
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
            BrowserBrand::Chrome => user_agents::chromium_user_agent_for_os(os, major),
            BrowserBrand::Edge => user_agents::edge_user_agent_for_os(os, major),
            BrowserBrand::Brave => user_agents::brave_user_agent_for_os(os, major),
            BrowserBrand::Opera => {
                let (chrome_major, opera_major) = opera_majors(os, major);
                user_agents::opera_user_agent_for_os(os, chrome_major, opera_major)
            }
            BrowserBrand::Vivaldi => user_agents::vivaldi_user_agent_for_os(os, major),
            BrowserBrand::Firefox => user_agents::firefox_user_agent(os, major),
            BrowserBrand::Safari => {
                if os == OsType::Ios {
                    user_agents::safari_ios_user_agent()
                } else {
                    user_agents::safari_macos_user_agent()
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
                let mut base = user_agents::opera_hints(chrome_major, opera_major);
                let template = user_agents::client_hints_for_brand(os, brand, chrome_major);
                base.platform = template.platform;
                base.platform_version = template.platform_version;
                base.architecture = template.architecture;
                base.bitness = template.bitness;
                base.model = template.model;
                base.mobile = template.mobile;
                base.form_factors = template.form_factors;
                base
            }
            _ => user_agents::client_hints_for_brand(os, brand, self.major()),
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
            .map(|m| Self {
                name: &m.name,
                row: m.row,
            })
            .ok_or_else(|| {
                UnknownSpecimen::for_kind(name, "machine", MACHINES.iter().map(|m| m.name.as_str()))
            })
    }

    /// Every known machine.
    pub fn all() -> impl Iterator<Item = Self> {
        MACHINES.iter().map(|m| Self {
            name: &m.name,
            row: m.row,
        })
    }

    /// The name of this machine.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// The operating system this machine runs.
    #[must_use]
    pub fn os(self) -> OsType {
        match self.row {
            MachineRow::Pc(os, _) => os,
            MachineRow::Mac(_) => OsType::Macos,
            MachineRow::Android(_) => OsType::Android,
            MachineRow::Iphone(_) => OsType::Ios,
        }
    }

    /// The unmasked WebGL vendor and renderer this machine reports.
    #[must_use]
    pub fn webgl(self) -> WebGl {
        self.row.webgl()
    }

    pub(crate) fn cores(self) -> u32 {
        const ANDROID_CORES: u32 = 8;
        const IPHONE_CORES: u32 = 6;
        match self.row {
            MachineRow::Pc(_, adapter) => adapter.tier.spec().cores[0],
            MachineRow::Mac(model) => model.cores,
            MachineRow::Android(_) => ANDROID_CORES,
            MachineRow::Iphone(_) => IPHONE_CORES,
        }
    }

    pub(crate) fn device_memory(self) -> Option<f64> {
        const CHROMIUM_CAP_MEMORY_GB: f64 = 8.0;
        match self.row {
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
        match self.row {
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
        match self.row {
            MachineRow::Mac(model) if model.screen.pixel_ratio >= 2.0 => RETINA_BITS,
            _ => STANDARD_BITS,
        }
    }

    pub(in crate::identity::fingerprint) fn android_device(self) -> Option<&'static AndroidDevice> {
        match self.row {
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
            .map(|p| Self {
                name: &p.0,
                region: p.1,
            })
            .ok_or_else(|| {
                UnknownSpecimen::for_kind(name, "place", PLACES.iter().map(|p| p.0.as_str()))
            })
    }

    /// Every known place.
    pub fn all() -> impl Iterator<Item = Self> {
        PLACES.iter().map(|p| Self {
            name: &p.0,
            region: p.1,
        })
    }

    /// The name of this place.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    pub(crate) const fn region(self) -> &'static RegionRow {
        self.region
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
            RenderingId::Chrome159MacosAarch64 => Build(BuildName::Static("chrome-159-macos")),
        }
    }

    /// The machine of this rendering.
    #[must_use]
    pub const fn machine(self) -> Machine {
        match self.0 {
            RenderingId::Chrome159MacosAarch64 => Machine {
                name: MACBOOK_13_M1.name,
                row: MachineRow::Mac(&MACBOOK_13_M1),
            },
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
