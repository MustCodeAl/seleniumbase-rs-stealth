//! Fingerprint / anti-detection profile configuration.
//!
//! A [`Fingerprint`] says what a browser should claim to be: its navigator,
//! screen, time zone, position, graphics, media devices, fonts, proxy and the
//! rest of what a page can probe.
//!
//! # One setting, four states
//!
//! Every setting is one [`Spoof`]: leave the browser's own value
//! ([`Natural`](Spoof::Natural), the default), draw a valid one
//! ([`Random`](Spoof::Random)), use exactly this one
//! ([`Value`](Spoof::Value), which a plain value converts to) or turn the API
//! off ([`Off`](Spoof::Off), where that means something). How the claims are
//! delivered, and which protections run beside them, is the
//! [`StealthPolicy`], not a setting.
//!
//! A fingerprint is built once, with [`Fingerprint::builder()`], and not
//! changed afterwards. To change one, take [`to_builder`](Fingerprint::to_builder)
//! and build again. Hand the result to `client::StealthLayer`, to a
//! [`BrowserConfig`](seleniumbase_rs::BrowserConfig) via
//! `client::BrowserConfigFingerprintExt`,
//! or to pure CDP [`LaunchOptions`](seleniumbase_rs::sb_cdp::LaunchOptions) via
//! `client::LaunchOptionsFingerprintExt` (when the `client` feature is enabled).
//!
//! # Example
//!
//! ```rust
//! use seleniumbase_rs_stealth::identity::fingerprint::{
//!     CanvasNoise, Fingerprint, Spoof, StealthPolicy,
//! };
//!
//! let fp = Fingerprint::builder()
//!     .timezone("Europe/Berlin")
//!     .screen(1920, 1080)
//!     .geolocation(Spoof::Random)
//!     .webrtc(Spoof::Off)
//!     .policy(StealthPolicy::balanced())
//!     .canvas_noise(CanvasNoise::Random)
//!     .build()?;
//!
//! assert!(fp.timezone().is_value());
//! assert!(fp.webrtc().is_off());
//! // The random position is a spot in Berlin, because the time zone is given.
//! let place = fp.geolocation().value().expect("a drawn position");
//! assert!((place.latitude - 52.5).abs() < 0.5);
//! # Ok::<(), seleniumbase_rs_stealth::identity::fingerprint::FingerprintError>(())
//! ```

use std::fmt;

use serde::{Deserialize, Serialize};

pub mod bayesian;
pub(crate) mod catalog;
mod compare;
pub(crate) mod consistency;
mod file;
pub mod generator;
pub mod mimic;
mod model;
pub mod policy;
pub mod profile;
pub mod randomize;
#[cfg(test)]
mod schema;
pub mod settings;
pub mod spoof;

pub use bayesian::{
    BayesianSampler, CoherenceAudit, DeviceCategory, FingerprintConverter, HeaderGenerator,
    RequestContext, SampleConstraints, audit_coherence,
};
pub use compare::{FingerprintComparison, SettingDiff};
pub use consistency::{Contradiction, Severity};
#[cfg(feature = "client")]
pub(crate) use consistency::{api_expected, gpu_architecture, gpu_maker, is_mobile_gpu};
pub use generator::{
    BatteryOverride, ConnectionOverride, FingerprintGenerator, FingerprintOptions,
    FingerprintOptionsBuilder, GeneratedFingerprint, ScreenConstraints,
};
pub use mimic::{
    Build, Machine, Place, Provenance, RecordedRendering, Rendering, Specimen, UnknownSpecimen,
};
pub use model::{BrowserVersion, Fingerprint, FingerprintBuilder};
pub use policy::{AudioNoise, CanvasNoise, StealthPolicy};
pub use profile::{
    AudioDynamicsCompressor, AudioMetadata, BatteryMetadata, ClientHintsHighEntropy,
    DisplayMetadata, GpuMetadata, HdrMode, MediaDeviceInfo, MediaDeviceMetadata, NetworkMetadata,
    ProfileFingerprint, ReducedMotion, ScreenOrientation, ScreenOrientationType, WebGlParameters,
    WebGpuLimits, WebGpuMetadata,
};
pub(crate) use settings::TASKBAR_HEIGHT;
pub use settings::{
    ColorGamut, ColorScheme, Contrast, Geolocation, KeyboardLayout, MediaDeviceSpec, MediaDevices,
    MediaFeatures, ScreenSize, WebGl, WebRtcAddresses,
};
pub use spoof::Spoof;

/// Browser persona requested by a profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum BrowserType {
    /// Chromium-based persona (default).
    #[default]
    #[serde(rename = "chromium")]
    Chromium,
    /// Firefox-oriented persona (conceptual; WebDriver mode uses Chromium).
    #[serde(rename = "firefox")]
    Firefox,
    /// Desktop Safari / WebKit persona (macOS).
    #[serde(rename = "safari")]
    Safari,
    /// Mobile Safari / WebKit persona (iOS).
    #[serde(rename = "mobile_safari")]
    MobileSafari,
}

impl BrowserType {
    /// Returns `true` when this persona uses the Blink/Chromium engine family.
    #[must_use]
    pub const fn is_chromium(self) -> bool {
        matches!(self, Self::Chromium)
    }

    /// Returns `true` when this persona uses the Gecko/Firefox engine family.
    #[must_use]
    pub const fn is_gecko(self) -> bool {
        matches!(self, Self::Firefox)
    }

    /// Returns `true` when this persona uses the WebKit/Safari engine family.
    #[must_use]
    pub const fn is_webkit(self) -> bool {
        matches!(self, Self::Safari | Self::MobileSafari)
    }

    /// Returns the default [`BrowserBrand`] for this engine family.
    #[must_use]
    pub const fn default_brand(self) -> BrowserBrand {
        match self {
            Self::Chromium => BrowserBrand::Chrome,
            Self::Firefox => BrowserBrand::Firefox,
            Self::Safari | Self::MobileSafari => BrowserBrand::Safari,
        }
    }
}

/// Specific browser brand within an engine family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum BrowserBrand {
    /// Google Chrome (default Chromium brand).
    #[default]
    #[serde(rename = "chrome", alias = "chromium")]
    Chrome,
    /// Microsoft Edge.
    #[serde(rename = "edge")]
    Edge,
    /// Brave Browser.
    #[serde(rename = "brave")]
    Brave,
    /// Opera Browser.
    #[serde(rename = "opera")]
    Opera,
    /// Vivaldi Browser.
    #[serde(rename = "vivaldi")]
    Vivaldi,
    /// Mozilla Firefox.
    #[serde(rename = "firefox")]
    Firefox,
    /// Apple Safari (macOS desktop and iOS mobile).
    #[serde(rename = "safari", alias = "mobile_safari")]
    Safari,
}

impl BrowserBrand {
    /// Returns `true` when this brand uses the Blink/Chromium engine family.
    #[must_use]
    pub const fn is_chromium(self) -> bool {
        matches!(
            self,
            Self::Chrome | Self::Edge | Self::Brave | Self::Opera | Self::Vivaldi
        )
    }

    /// Returns `true` when this brand uses the Gecko/Firefox engine family.
    #[must_use]
    pub const fn is_gecko(self) -> bool {
        matches!(self, Self::Firefox)
    }

    /// Returns `true` when this brand uses the WebKit/Safari engine family.
    #[must_use]
    pub const fn is_webkit(self) -> bool {
        matches!(self, Self::Safari)
    }

    /// Returns the [`BrowserType`] engine persona for this brand on `os`.
    #[must_use]
    pub const fn browser_type(self, os: OsType) -> BrowserType {
        match self {
            Self::Chrome | Self::Edge | Self::Brave | Self::Opera | Self::Vivaldi => {
                BrowserType::Chromium
            }
            Self::Firefox => BrowserType::Firefox,
            Self::Safari => match os {
                OsType::Ios => BrowserType::MobileSafari,
                _ => BrowserType::Safari,
            },
        }
    }
}

/// Operating-system persona.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum OsType {
    #[default]
    Windows,
    Macos,
    Linux,
    Android,
    /// iOS / iPadOS persona.
    #[serde(rename = "ios", alias = "ipados")]
    Ios,
}

const DEFAULT_DESKTOP_SCREEN: (u32, u32) = (1920, 1080);
const DEFAULT_ANDROID_SCREEN: (u32, u32) = (412, 732);
const DEFAULT_IOS_SCREEN: (u32, u32) = (390, 844);
const DEFAULT_CONNECTION_RTT_MS: u32 = 50;
const DEFAULT_CONNECTION_DOWNLINK_MBPS: f64 = 10.0;
const DEFAULT_MIN_KEYSTROKE_DELAY_MS: u64 = 40;
const DEFAULT_MAX_KEYSTROKE_DELAY_MS: u64 = 180;
const DEFAULT_MOUSE_STEPS: u32 = 24;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

impl OsType {
    /// Returns the `navigator.platform` value that matches the OS persona.
    pub fn platform(&self) -> &'static str {
        match self {
            OsType::Windows => "Win32",
            OsType::Macos => "MacIntel",
            OsType::Linux => "Linux x86_64",
            OsType::Android => "Linux armv8l",
            OsType::Ios => "iPhone",
        }
    }

    /// Common default screen size for the OS persona.
    pub fn default_screen(&self) -> (u32, u32) {
        match self {
            OsType::Windows | OsType::Macos | OsType::Linux => DEFAULT_DESKTOP_SCREEN,
            OsType::Android => DEFAULT_ANDROID_SCREEN,
            OsType::Ios => DEFAULT_IOS_SCREEN,
        }
    }

    /// Returns true for mobile OS personas that typically use touch input.
    pub fn is_mobile(&self) -> bool {
        matches!(self, OsType::Android | OsType::Ios)
    }
}

/// Controls whether Chrome launches with QUIC enabled, disabled, or left at its default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum QuicMode {
    #[default]
    Natural,
    Disabled,
    Enabled,
    ForceHttp2,
    Auto,
}

/// WebRTC IP-handling policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum WebRtcPolicy {
    #[default]
    DisableNonProxiedUdp,
    PublicAndPrivateInterfaces,
    PublicInterfaceOnly,
}

impl From<WebRtcPolicy> for seleniumbase_rs::WebRtcPolicy {
    fn from(policy: WebRtcPolicy) -> Self {
        match policy {
            WebRtcPolicy::DisableNonProxiedUdp => Self::DisableNonProxiedUdp,
            WebRtcPolicy::PublicAndPrivateInterfaces => Self::PublicAndPrivateInterfaces,
            WebRtcPolicy::PublicInterfaceOnly => Self::PublicInterfaceOnly,
        }
    }
}

impl From<seleniumbase_rs::WebRtcPolicy> for WebRtcPolicy {
    fn from(policy: seleniumbase_rs::WebRtcPolicy) -> Self {
        match policy {
            seleniumbase_rs::WebRtcPolicy::DisableNonProxiedUdp => Self::DisableNonProxiedUdp,
            seleniumbase_rs::WebRtcPolicy::PublicAndPrivateInterfaces => {
                Self::PublicAndPrivateInterfaces
            }
            seleniumbase_rs::WebRtcPolicy::PublicInterfaceOnly => Self::PublicInterfaceOnly,
            _ => Self::DisableNonProxiedUdp,
        }
    }
}

/// Proxy configuration for a profile.
#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProxyConfig {
    pub r#type: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub save_traffic: bool,
}

// Written by hand so that logging a fingerprint never prints the password.
impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("type", &self.r#type)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("save_traffic", &self.save_traffic)
            .finish()
    }
}

impl ProxyConfig {
    /// Returns the proxy URL used for Chrome command-line flags.
    pub fn to_url(&self) -> String {
        let auth = match (&self.username, &self.password) {
            (Some(user), Some(pass)) => format!("{user}:{pass}@"),
            _ => String::new(),
        };
        format!("{}://{}{}:{}", self.r#type, auth, self.host, self.port)
    }
}

/// JSON has no infinity, so the two battery times that can be infinite are
/// written as `null` and read back as infinity.
mod infinite_as_null {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
        if value.is_finite() {
            serializer.serialize_f64(*value)
        } else {
            serializer.serialize_none()
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
        Ok(Option::<f64>::deserialize(deserializer)?.unwrap_or(f64::INFINITY))
    }

    pub(super) fn infinity() -> f64 {
        f64::INFINITY
    }
}

/// Battery Status API profile (`navigator.getBattery()`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BatteryProfile {
    pub charging: bool,
    /// Battery level in the range `0.0..=1.0`.
    pub level: f64,
    /// Seconds until fully charged (`f64::INFINITY` when unknown; `null` in JSON).
    #[serde(with = "infinite_as_null", default = "infinite_as_null::infinity")]
    #[cfg_attr(test, schemars(with = "Option<f64>"))]
    pub charging_time: f64,
    /// Seconds until empty (`f64::INFINITY` when charging; `null` in JSON).
    #[serde(with = "infinite_as_null", default = "infinite_as_null::infinity")]
    #[cfg_attr(test, schemars(with = "Option<f64>"))]
    pub discharging_time: f64,
}

impl Default for BatteryProfile {
    fn default() -> Self {
        Self {
            charging: true,
            level: 1.0,
            charging_time: 0.0,
            discharging_time: f64::INFINITY,
        }
    }
}

/// Network Information API profile (`navigator.connection`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ConnectionProfile {
    pub effective_type: String,
    pub rtt: u32,
    pub downlink: f64,
    pub save_data: bool,
}

impl Default for ConnectionProfile {
    fn default() -> Self {
        Self {
            effective_type: "4g".to_owned(),
            rtt: DEFAULT_CONNECTION_RTT_MS,
            downlink: DEFAULT_CONNECTION_DOWNLINK_MBPS,
            save_data: false,
        }
    }
}

/// A single synthesized speech voice for `speechSynthesis.getVoices()`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SpeechVoice {
    pub name: String,
    pub lang: String,
    pub default: bool,
    pub local_service: bool,
    pub voice_uri: String,
}

impl SpeechVoice {
    /// Creates a local speech synthesis voice with `voice_uri` equal to `name`.
    #[must_use]
    pub fn new(name: impl Into<String>, lang: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            voice_uri: name.clone(),
            name,
            lang: lang.into(),
            local_service: true,
            default: false,
        }
    }

    /// Returns a plausible default set of English voices (those of Windows).
    #[must_use]
    pub fn default_set() -> Vec<Self> {
        vec![
            Self {
                name: "Microsoft David - English (United States)".to_owned(),
                lang: "en-US".to_owned(),
                default: true,
                local_service: true,
                voice_uri: "Microsoft David - English (United States)".to_owned(),
            },
            Self {
                name: "Microsoft Zira - English (United States)".to_owned(),
                lang: "en-US".to_owned(),
                default: false,
                local_service: true,
                voice_uri: "Microsoft Zira - English (United States)".to_owned(),
            },
            Self {
                name: "Google US English".to_owned(),
                lang: "en-US".to_owned(),
                default: false,
                local_service: false,
                voice_uri: "Google US English".to_owned(),
            },
        ]
    }

    /// Returns a realistic OS-matched default voice list.
    #[must_use]
    pub fn defaults_for(os: OsType) -> Vec<Self> {
        let mut voices = match os {
            OsType::Macos | OsType::Ios => vec![
                Self::new("Samantha", "en-US"),
                Self::new("Alex", "en-US"),
                Self::new("Victoria", "en-US"),
                Self::new("Daniel", "en-GB"),
            ],
            OsType::Windows => vec![
                Self::new("Microsoft David - English (United States)", "en-US"),
                Self::new("Microsoft Zira - English (United States)", "en-US"),
                Self::new("Microsoft Mark - English (United States)", "en-US"),
                Self::new("Google US English", "en-US"),
            ],
            OsType::Linux | OsType::Android => vec![
                Self::new("Google US English", "en-US"),
                Self::new("Google UK English Female", "en-GB"),
                Self::new("Google UK English Male", "en-GB"),
            ],
        };
        if let Some(first) = voices.first_mut() {
            first.default = true;
        }
        voices
    }
}

/// A `(brand, version)` pair used by the Client Hints `brands` array.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BrandVersion {
    pub brand: String,
    pub version: String,
}

impl BrandVersion {
    pub fn new(brand: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            brand: brand.into(),
            version: version.into(),
        }
    }
}

/// User-Agent Client Hints (`navigator.userAgentData`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ClientHints {
    pub brands: Vec<BrandVersion>,
    pub full_version_list: Vec<BrandVersion>,
    pub platform: String,
    pub platform_version: String,
    pub architecture: String,
    pub bitness: String,
    pub model: String,
    pub ua_full_version: String,
    pub mobile: bool,
    /// Whether the browser runs as a 32-bit process on a 64-bit system (`Sec-CH-UA-WoW64`).
    #[serde(default)]
    pub wow64: bool,
    /// Client Hints form factors, such as `Desktop` or `Mobile` (`Sec-CH-UA-Form-Factors`).
    #[serde(default)]
    pub form_factors: Vec<String>,
}

/// Humanized input-timing configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HumanizeConfig {
    pub enabled: bool,
    pub min_keystroke_delay_ms: u64,
    pub max_keystroke_delay_ms: u64,
    /// Number of intermediate points sampled along a mouse path.
    pub mouse_steps: u32,
}

impl Default for HumanizeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_keystroke_delay_ms: DEFAULT_MIN_KEYSTROKE_DELAY_MS,
            max_keystroke_delay_ms: DEFAULT_MAX_KEYSTROKE_DELAY_MS,
            mouse_steps: DEFAULT_MOUSE_STEPS,
        }
    }
}

/// Default list of well-known tracking / fingerprinting script hosts that a
/// network interceptor may block. This is a generic, brand-neutral starter set.
pub fn default_tracker_hosts() -> Vec<String> {
    [
        "doubleclick.net",
        "googlesyndication.com",
        "google-analytics.com",
        "googletagmanager.com",
        "adservice.google.com",
        "facebook.net",
        "connect.facebook.net",
        "fpjs.io",
        "fingerprintjs.com",
        "cdn.fingerprint.com",
        "scorecardresearch.com",
        "hotjar.com",
        "segment.io",
        "amplitude.com",
        "mixpanel.com",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Coherence report produced by [`Fingerprint::validate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoherenceReport {
    /// Hard inconsistencies likely to trip detection (e.g. OS/UA mismatch).
    pub errors: Vec<String>,
    /// Softer issues worth reviewing.
    pub warnings: Vec<String>,
}

impl CoherenceReport {
    /// Returns `true` when there are no hard errors.
    pub fn is_coherent(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Why a [`FingerprintBuilder`] could not build a fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FingerprintError {
    /// A setting was given [`Off`](Spoof::Off), which means nothing for it.
    ///
    /// Only geolocation, WebRTC, media devices, battery, Bluetooth, speech
    /// voices, network information and Client Hints have an off state.
    #[error(
        "{setting} cannot be Off: only geolocation, webrtc, media_devices, battery, bluetooth, speech_voices, connection and client_hints have an off state"
    )]
    OffNotAvailable {
        /// The name of the setting, as its builder method is named.
        setting: &'static str,
    },
    /// A setting was given [`Random`](Spoof::Random), but there is no value to
    /// draw for it.
    #[error("{setting} cannot be Random: there is no value to draw for it")]
    NoRandomValue {
        /// The name of the setting, as its builder method is named.
        setting: &'static str,
    },
    /// A setting was given [`Random`](Spoof::Random), but nothing coherent with
    /// the settings that were given can be drawn.
    #[error("no coherent random {setting}: {reason}")]
    Incoherent {
        /// The name of the setting, as its builder method is named.
        setting: &'static str,
        /// What the draw could not agree with.
        reason: String,
    },
}

impl From<FingerprintError> for seleniumbase_rs::error::SeleniumBaseError {
    fn from(error: FingerprintError) -> Self {
        Self::stealth(error.to_string())
    }
}

/// A part of a browser's identity that a fingerprint can mask.
///
/// [`Fingerprint::is_masked`] answers, for one of these, whether the
/// fingerprint spoofs it: the settings that belong to it are not `Natural`, or,
/// for the ones without a value of their own, the [`StealthPolicy`] switches it
/// on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Dimension {
    /// User agent, platform, cores, memory, touch points, vendor and the like.
    Navigator,
    /// `navigator.language`, `navigator.languages` and `Accept-Language`.
    Localization,
    /// The time zone.
    Timezone,
    /// `navigator.keyboard.getLayoutMap()`.
    Keyboard,

    /// `screen.*`, the window size and the device pixel ratio.
    Screen,
    /// The colour gamut and the preferences `matchMedia` and `@media` report.
    MediaFeatures,

    /// The WebGL vendor and renderer.
    Graphics,
    /// The installed fonts.
    Fonts,
    /// Camera, microphone and speaker lists.
    MediaDevices,
    /// The position `navigator.geolocation` reports.
    Geolocation,
    /// WebRTC address leaks.
    WebRtc,
    /// Canvas read-back noise.
    Canvas,
    /// Audio read-back noise.
    Audio,
    /// The Battery Status API.
    Battery,
    /// The Network Information API.
    Connection,
    /// The storage quota a page is told (`navigator.storage.estimate()`).
    Storage,

    /// `speechSynthesis.getVoices()`.
    Speech,
    /// User-Agent Client Hints.
    ClientHints,
    /// The proxy the browser is launched with.
    Proxy,
    /// Ports blocked on the loopback names.
    Ports,
    /// The tracker host block list.
    Trackers,
    /// The Web Bluetooth API.
    Bluetooth,
    /// The `window.chrome` stubs.
    ChromeRuntime,
    /// The headless fixes (permissions, page visibility, hairline).
    Headless,
    /// `Function.prototype.toString` masking.
    NativeToString,
}

/// Mask XORed into the seed for audio signal noise so scripts keep separate seeds.
#[cfg(feature = "client")]
pub(crate) const AUDIO_SEED_MASK: u64 = 0x5DEE_CE66;

/// The graphics API a WebGL vendor and renderer string names, with the systems
/// that report it: Direct3D on Windows, Apple's GPU or Metal on macOS and iOS,
/// Mesa on Linux, a mobile GPU on Android. `None` for a string that names no
/// family this crate knows.
pub(crate) fn renderer_family(named: &str) -> Option<(&'static str, &'static [OsType])> {
    const FAMILIES: [(&[&str], &str, &[OsType]); 4] = [
        (&["Direct3D", "D3D11"], "Direct3D", &[OsType::Windows]),
        (
            &["Metal", "Apple"],
            "Apple GPU or Metal",
            &[OsType::Macos, OsType::Ios],
        ),
        (&["Mesa"], "Mesa", &[OsType::Linux]),
        (
            &["Adreno", "Mali", "PowerVR"],
            "mobile GPU",
            &[OsType::Android],
        ),
    ];
    FAMILIES
        .iter()
        .find(|(needles, _, _)| needles.iter().any(|needle| named.contains(needle)))
        .map(|(_, api, systems)| (*api, *systems))
}

/// The Chrome major a user agent names.
pub(super) fn chrome_major_of(ua: &str) -> Option<u32> {
    let rest = ua.split("Chrome/").nth(1)?;
    rest.split('.').next()?.parse().ok()
}

/// The `navigator.languages` list for `locale`, as a comma-separated string:
/// the table's list when the locale is in `catalog::REGION_TABLE`,
/// otherwise the locale and its bare language.
pub(crate) fn languages_for_locale(locale: &str) -> String {
    if let Some(known) = catalog::REGION_TABLE
        .iter()
        .find(|l| l.tag.eq_ignore_ascii_case(locale))
    {
        return known.languages.join(",");
    }
    match locale.split_once('-') {
        Some((language, _)) if !language.is_empty() => format!("{locale},{language}"),
        _ => locale.to_owned(),
    }
}

/// The operating system a user agent names, if it names one this crate models.
pub(super) fn os_of_user_agent(ua: &str) -> Option<OsType> {
    let ua = ua.to_ascii_lowercase();
    if ua.contains("iphone") || ua.contains("ipad") {
        Some(OsType::Ios)
    } else if ua.contains("android") {
        Some(OsType::Android)
    } else if ua.contains("windows") {
        Some(OsType::Windows)
    } else if ua.contains("mac os") {
        Some(OsType::Macos)
    } else if ua.contains("linux") || ua.contains("x11") {
        Some(OsType::Linux)
    } else {
        None
    }
}

/// FNV-1a 64-bit hash used to derive a stable noise seed from the user-agent.
pub(super) fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = FNV1A_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}
