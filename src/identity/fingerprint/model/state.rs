use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::{
    AudioNoise, BatteryProfile, BrowserType, CanvasNoise, ClientHints, ConnectionProfile,
    Dimension, FingerprintError, Geolocation, HumanizeConfig, KeyboardLayout, MediaDevices,
    MediaFeatures, OsType, ProxyConfig, QuicMode, ScreenSize, SpeechVoice, Spoof, StealthPolicy,
    TASKBAR_HEIGHT, WebGl, WebRtcAddresses, WebRtcPolicy, catalog, chrome_major_of,
    default_tracker_hosts, fnv1a, languages_for_locale, os_of_user_agent, randomize,
};

/// What a stable noise seed is derived from when nothing gives one.
const DEFAULT_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

fn deserialize_languages_spoof<'de, D>(deserializer: D) -> Result<Spoof<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireLang {
        Spoof(Spoof<String>),
        List(Vec<String>),
    }

    match WireLang::deserialize(deserializer)? {
        WireLang::Spoof(s) => Ok(s),
        WireLang::List(list) => Ok(Spoof::Value(list.join(","))),
    }
}

/// The data of a [`Fingerprint`]: one field per setting.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub(in crate::identity::fingerprint) struct Fields {
    /// The browser the identity claims to be. `chromium` by default.
    browser_type: BrowserType,
    /// The operating system the identity claims. Taken from the user agent when
    /// the file does not say, and Windows when that names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    os_type: Option<OsType>,
    /// The Chromium major version the identity claims, such as 155.
    #[serde(skip_serializing_if = "Option::is_none")]
    core_version: Option<u32>,
    /// The seed of the random draws and of the canvas and audio noise.
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<u64>,

    // Navigator
    /// `navigator.userAgent` and the `User-Agent` header.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    user_agent: Spoof<String>,
    /// `navigator.platform`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    platform: Spoof<String>,
    /// `navigator.hardwareConcurrency`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    hardware_concurrency: Spoof<u32>,
    /// `navigator.deviceMemory`, in gigabytes.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    device_memory: Spoof<f64>,
    /// `navigator.maxTouchPoints`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    max_touch_points: Spoof<u32>,
    /// `navigator.vendor`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    vendor: Spoof<String>,
    /// `navigator.oscpu` (Firefox persona).
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    oscpu: Spoof<String>,
    /// `navigator.productSub`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    product_sub: Spoof<String>,
    /// `navigator.buildID` (Firefox persona).
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    build_id: Spoof<String>,
    /// `navigator.appVersion`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    app_version: Spoof<String>,

    // Localization and time zone
    /// `navigator.language`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    locale: Spoof<String>,
    /// `navigator.languages`, comma-separated; quality values are ignored.
    #[serde(
        default,
        deserialize_with = "deserialize_languages_spoof",
        skip_serializing_if = "Spoof::is_natural"
    )]
    languages: Spoof<String>,
    /// The `Accept-Language` header.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    accept_languages: Spoof<String>,
    /// The IANA time zone, such as `Europe/Berlin`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    timezone: Spoof<String>,
    /// The layout `navigator.keyboard.getLayoutMap()` reports.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    keyboard_layout: Spoof<KeyboardLayout>,

    // Screen
    /// `screen.width` and `screen.height`, in CSS pixels.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    screen: Spoof<ScreenSize>,
    /// `screen.availWidth` and `screen.availHeight`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    avail_screen: Spoof<ScreenSize>,
    /// `window.devicePixelRatio`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pixel_ratio: Spoof<f64>,
    /// `screen.colorDepth`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    color_depth: Spoof<u32>,
    /// The display's colour gamut and the user's preferences, as `matchMedia`
    /// and `@media` report them.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    media_features: Spoof<MediaFeatures>,

    // Everything else a page can probe
    /// The unmasked WebGL vendor and renderer.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    webgl: Spoof<WebGl>,
    /// What `enumerateDevices()` lists. `off` lists none.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    media_devices: Spoof<MediaDevices>,
    /// The position `navigator.geolocation` reports. `off` denies the request.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    geolocation: Spoof<Geolocation>,
    /// The installed fonts.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    fonts: Spoof<Vec<String>>,
    /// The proxy the browser is launched with. May hold a login.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    proxy: Spoof<ProxyConfig>,
    /// The addresses WebRTC reports. `off` makes WebRTC unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    webrtc: Spoof<WebRtcAddresses>,
    /// The Battery Status API. `off` makes it unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    battery: Spoof<BatteryProfile>,
    /// The Network Information API. `off` makes it unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    connection: Spoof<ConnectionProfile>,
    /// The quota `navigator.storage.estimate()` reports, in bytes.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    storage_quota: Spoof<u64>,

    /// `speechSynthesis.getVoices()`. `off` lists none.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    speech_voices: Spoof<Vec<SpeechVoice>>,
    /// Web Bluetooth: `true` has an adapter, `false` has none, `off` makes the API
    /// unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    bluetooth: Spoof<bool>,
    /// User-Agent Client Hints (`navigator.userAgentData`). `off` makes them
    /// unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    client_hints: Spoof<ClientHints>,

    // How the claims are delivered, and the profile's housekeeping
    /// How the claims are delivered and which protections run beside them.
    policy: StealthPolicy,
    /// Humanized input timing.
    humanize: HumanizeConfig,
    /// Whether `localStorage` is kept between sessions of the profile.
    local_storage: bool,
    /// Whether service workers are kept between sessions of the profile.
    save_service_worker: bool,
    /// The URLs the profile opens at start.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    custom_start_urls: Vec<String>,
    /// Extra browser command-line parameters.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    cmd_params: HashMap<String, String>,

    // Profile JSON top-level convenience fields aligned with builder / API methods
    /// Direct WebGL vendor string (`webgl_vendor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webgl_vendor: Option<String>,
    /// Direct WebGL renderer string (`webgl_renderer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webgl_renderer: Option<String>,
    /// Canvas noise policy (`canvas_noise`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    canvas_noise: Option<CanvasNoise>,
    /// Audio noise policy (`audio_noise`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audio_noise: Option<AudioNoise>,
    /// WebRTC IP handling policy (`webrtc_policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webrtc_policy: Option<WebRtcPolicy>,
    /// Web Audio sample rate in Hz (`audio_sample_rate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audio_sample_rate: Option<u32>,
}

impl Default for Fields {
    fn default() -> Self {
        Self {
            browser_type: BrowserType::default(),
            os_type: None,
            core_version: None,
            seed: None,
            user_agent: Spoof::Natural,
            platform: Spoof::Natural,
            hardware_concurrency: Spoof::Natural,
            device_memory: Spoof::Natural,
            max_touch_points: Spoof::Natural,
            vendor: Spoof::Natural,
            oscpu: Spoof::Natural,
            product_sub: Spoof::Natural,
            build_id: Spoof::Natural,
            app_version: Spoof::Natural,
            locale: Spoof::Natural,
            languages: Spoof::Natural,
            accept_languages: Spoof::Natural,
            timezone: Spoof::Natural,
            keyboard_layout: Spoof::Natural,

            screen: Spoof::Natural,
            avail_screen: Spoof::Natural,
            pixel_ratio: Spoof::Natural,
            color_depth: Spoof::Natural,
            media_features: Spoof::Natural,

            webgl: Spoof::Natural,
            media_devices: Spoof::Natural,
            geolocation: Spoof::Natural,
            fonts: Spoof::Natural,
            proxy: Spoof::Natural,
            webrtc: Spoof::Natural,
            battery: Spoof::Natural,
            connection: Spoof::Natural,
            storage_quota: Spoof::Natural,

            speech_voices: Spoof::Natural,
            bluetooth: Spoof::Natural,
            client_hints: Spoof::Natural,
            policy: StealthPolicy::default(),
            humanize: HumanizeConfig::default(),
            local_storage: false,
            save_service_worker: false,
            custom_start_urls: Vec::new(),
            cmd_params: HashMap::new(),
            webgl_vendor: None,
            webgl_renderer: None,
            canvas_noise: None,
            audio_noise: None,
            webrtc_policy: None,
            audio_sample_rate: None,
        }
    }
}

impl Fields {
    /// The operating-system persona; Windows while none is set.
    const fn os(&self) -> OsType {
        match self.os_type {
            Some(os) => os,
            None => OsType::Windows,
        }
    }
}

/// Defines the read accessors of [`Fingerprint`], one per setting.
macro_rules! accessors {
    ($($(#[$doc:meta])* $name:ident: $ty:ty;)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub const fn $name(&self) -> &$ty {
                &self.0.$name
            }
        )*
    };
}

/// Complete browser fingerprint / anti-detection profile.
///
/// Build one with [`Fingerprint::builder`] or take a preset such as
/// [`windows_desktop`](Fingerprint::windows_desktop). It cannot be changed
/// afterwards: the fields are private, and [`to_builder`](Fingerprint::to_builder)
/// starts a builder from it. A built fingerprint holds no
/// [`Random`](Spoof::Random): the builder drew those values.
///
/// # Examples
///
/// ```
/// use seleniumbase_rs_stealth::identity::fingerprint::{Fingerprint, Spoof};
///
/// let fp = Fingerprint::windows_desktop();
/// assert_eq!(fp.screen().value().map(|s| s.width), Some(1920));
///
/// // Change one thing: take the builder back, change it, build again.
/// let wider = fp.to_builder().screen(2560, 1440).build()?;
/// assert_eq!(wider.screen().value().map(|s| s.width), Some(2560));
/// assert!(wider.hardware_concurrency().is_value());
/// # Ok::<(), seleniumbase_rs_stealth::identity::fingerprint::FingerprintError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[cfg_attr(
    test,
    schemars(
        title = "Fingerprint",
        description = "What a browser claims to be, as seleniumbase-rs reads it: one entry per \
                       setting, each \"natural\" (left out), \"random\", \"off\" or a value. A \
                       setting that is left out is the browser's own."
    )
)]
#[serde(transparent)]
pub struct Fingerprint(Fields);

/// The fingerprint of a builder with nothing set: every setting `Natural`, with
/// the seed the builder gives it, so it equals `Fingerprint::builder().build()`.
impl Default for Fingerprint {
    fn default() -> Self {
        Self::builder().build().unwrap_or_else(|error| {
            tracing::warn!(%error, "default fingerprint builder failed");
            Self(Fields::default())
        })
    }
}

/// A fingerprint is read as the builder would build it: a `"random"` setting is
/// drawn, an `"off"` where it means nothing is an error, and a field this
/// version does not know is an error (the flat shape of the old versions is
/// one).
impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = Fields::deserialize(deserializer)?;
        FingerprintBuilder::from_fields(fields)
            .build()
            .map_err(serde::de::Error::custom)
    }
}

impl Fingerprint {
    /// Returns a builder for fluent construction.
    pub fn builder() -> FingerprintBuilder {
        FingerprintBuilder::default()
    }

    /// A builder that starts from this fingerprint, to change a setting and
    /// build another.
    #[must_use]
    pub fn to_builder(&self) -> FingerprintBuilder {
        FingerprintBuilder::from_fields(self.0.clone())
    }

    /// The browser persona.
    #[must_use]
    pub const fn browser_type(&self) -> BrowserType {
        self.0.browser_type
    }

    /// The operating-system persona.
    #[must_use]
    pub const fn os_type(&self) -> OsType {
        self.0.os()
    }

    /// The Chromium major version the identity claims, if it says.
    #[must_use]
    pub const fn core_version(&self) -> Option<u32> {
        self.0.core_version
    }

    /// The seed of the deterministic noise and of the random draws.
    ///
    /// It is the one given with [`seed`](FingerprintBuilder::seed). Without
    /// one, it is fresh entropy when a setting was drawn at random, and a value
    /// derived from the user agent otherwise, so the same persona gets the same
    /// noise on every launch.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.0.seed.unwrap_or(DEFAULT_SEED)
    }

    accessors! {
        /// `navigator.userAgent` and the `User-Agent` header.
        user_agent: Spoof<String>;
        /// `navigator.platform`.
        platform: Spoof<String>;
        /// `navigator.hardwareConcurrency`.
        hardware_concurrency: Spoof<u32>;
        /// `navigator.deviceMemory`.
        device_memory: Spoof<f64>;
        /// `navigator.maxTouchPoints`.
        max_touch_points: Spoof<u32>;
        /// `navigator.vendor`.
        vendor: Spoof<String>;
        /// `navigator.oscpu` (Firefox persona).
        oscpu: Spoof<String>;
        /// `navigator.productSub`.
        product_sub: Spoof<String>;
        /// `navigator.buildID` (Firefox persona).
        build_id: Spoof<String>;
        /// `navigator.appVersion`.
        app_version: Spoof<String>;
        /// `navigator.language`.
        locale: Spoof<String>;
        /// `navigator.languages`, comma-separated.
        languages: Spoof<String>;
        /// The `Accept-Language` header.
        accept_languages: Spoof<String>;
        /// The IANA time zone.
        timezone: Spoof<String>;
        /// The layout `navigator.keyboard.getLayoutMap()` reports.
        keyboard_layout: Spoof<KeyboardLayout>;

        /// `screen.width` and `screen.height`.
        screen: Spoof<ScreenSize>;
        /// `screen.availWidth` and `screen.availHeight`.
        avail_screen: Spoof<ScreenSize>;
        /// `window.devicePixelRatio`.
        pixel_ratio: Spoof<f64>;
        /// `screen.colorDepth`.
        color_depth: Spoof<u32>;
        /// What `matchMedia` and `@media` report about the display and the
        /// user's preferences.
        media_features: Spoof<MediaFeatures>;

        /// The unmasked WebGL vendor and renderer.
        webgl: Spoof<WebGl>;
        /// What `enumerateDevices()` lists. `Off` lists none.
        media_devices: Spoof<MediaDevices>;
        /// The position `navigator.geolocation` reports. `Off` denies the request.
        geolocation: Spoof<Geolocation>;
        /// The installed fonts.
        fonts: Spoof<Vec<String>>;
        /// The proxy the browser is launched with.
        proxy: Spoof<ProxyConfig>;
        /// The addresses WebRTC reports. `Off` makes WebRTC unavailable.
        webrtc: Spoof<WebRtcAddresses>;
        /// The Battery Status API. `Off` makes it unavailable.
        battery: Spoof<BatteryProfile>;
        /// The Network Information API. `Off` makes it unavailable.
        connection: Spoof<ConnectionProfile>;
        /// The quota `navigator.storage.estimate()` reports, in bytes.
        storage_quota: Spoof<u64>;

        /// `speechSynthesis.getVoices()`. `Off` lists none.
        speech_voices: Spoof<Vec<SpeechVoice>>;
        /// Web Bluetooth: `Value(true)` has an adapter, `Value(false)` has none,
        /// `Off` makes the API unavailable.
        bluetooth: Spoof<bool>;
        /// User-Agent Client Hints. `Off` makes `navigator.userAgentData` unavailable.
        client_hints: Spoof<ClientHints>;
        /// How the claims are delivered and which protections run beside them.
        policy: StealthPolicy;
        /// Humanized input timing.
        humanize: HumanizeConfig;
        /// The URLs the profile opens at start.
        custom_start_urls: Vec<String>;
        /// Extra browser command-line parameters.
        cmd_params: HashMap<String, String>;
    }

    /// Whether `localStorage` is kept between sessions of the profile.
    #[must_use]
    pub const fn local_storage(&self) -> bool {
        self.0.local_storage
    }

    /// Whether service workers are kept between sessions of the profile.
    #[must_use]
    pub const fn save_service_worker(&self) -> bool {
        self.0.save_service_worker
    }

    /// The tracker host block list, defaulting to [`default_tracker_hosts`]
    /// when the policy gives none.
    pub fn tracker_hosts(&self) -> Vec<String> {
        if self.0.policy.blocked_trackers.is_empty() {
            default_tracker_hosts()
        } else {
            self.0.policy.blocked_trackers.clone()
        }
    }

    /// The unmasked WebGL vendor string, if set.
    #[must_use]
    pub fn webgl_vendor(&self) -> Option<&str> {
        self.0.webgl.value().and_then(|gl| gl.vendor.as_deref())
    }

    /// The unmasked WebGL renderer string, if set.
    #[must_use]
    pub fn webgl_renderer(&self) -> Option<&str> {
        self.0.webgl.value().and_then(|gl| gl.renderer.as_deref())
    }

    /// The canvas noise policy.
    #[must_use]
    pub const fn canvas_noise(&self) -> CanvasNoise {
        self.0.policy.canvas_noise
    }

    /// The audio noise policy.
    #[must_use]
    pub const fn audio_noise(&self) -> AudioNoise {
        self.0.policy.audio_noise
    }

    /// IP-handling policy applied when WebRTC spoofing is enabled, or `None` if left unconfigured.
    #[must_use]
    pub const fn webrtc_policy(&self) -> Option<WebRtcPolicy> {
        self.0.policy.webrtc_policy
    }

    /// The Web Audio sample rate in Hz, if configured.
    #[must_use]
    pub const fn audio_sample_rate(&self) -> Option<u32> {
        self.0.audio_sample_rate
    }

    /// Whether this fingerprint spoofs `dimension`.
    ///
    /// This is the one predicate the page-script providers, the launch
    /// arguments, the protocol overrides and the proxy all ask. A dimension is
    /// on when a setting that belongs to it is not
    /// [`Natural`](Spoof::Natural); the few dimensions without a setting of
    /// their own follow the [`StealthPolicy`] (`NativeToString` is on unless
    /// the policy switches it off).
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_stealth::identity::fingerprint::{Dimension, Fingerprint};
    ///
    /// let fp = Fingerprint::builder().timezone("Europe/Berlin").build()?;
    /// assert!(fp.is_masked(Dimension::Timezone));
    /// assert!(!fp.is_masked(Dimension::Screen));
    /// # Ok::<(), seleniumbase_rs_stealth::identity::fingerprint::FingerprintError>(())
    /// ```
    #[must_use]
    pub fn is_masked(&self, dimension: Dimension) -> bool {
        let f = &self.0;
        match dimension {
            Dimension::Navigator => [
                f.user_agent.is_set(),
                f.platform.is_set(),
                f.hardware_concurrency.is_set(),
                f.device_memory.is_set(),
                f.max_touch_points.is_set(),
                f.vendor.is_set(),
                f.oscpu.is_set(),
                f.product_sub.is_set(),
                f.build_id.is_set(),
                f.app_version.is_set(),
            ]
            .contains(&true),
            Dimension::Localization => {
                f.locale.is_set() || f.languages.is_set() || f.accept_languages.is_set()
            }
            Dimension::Timezone => f.timezone.is_set(),
            Dimension::Keyboard => f.keyboard_layout.is_set(),

            Dimension::Screen => {
                f.screen.is_set()
                    || f.avail_screen.is_set()
                    || f.pixel_ratio.is_set()
                    || f.color_depth.is_set()
            }
            Dimension::MediaFeatures => f.media_features.is_set(),

            Dimension::Graphics => f.webgl.is_set(),
            Dimension::Fonts => f.fonts.is_set(),
            Dimension::MediaDevices => f.media_devices.is_set(),
            Dimension::Geolocation => f.geolocation.is_set(),
            Dimension::WebRtc => f.webrtc.is_set() || f.policy.webrtc_policy.is_some(),
            Dimension::Canvas => f.policy.canvas_noise.adds_noise(),
            Dimension::Audio => f.policy.audio_noise.adds_noise(),
            Dimension::Battery => f.battery.is_set(),
            Dimension::Connection => f.connection.is_set(),
            Dimension::Storage => f.storage_quota.is_set(),

            Dimension::Speech => f.speech_voices.is_set(),
            Dimension::ClientHints => f.client_hints.is_set(),
            Dimension::Proxy => f.proxy.is_value(),
            Dimension::Ports => !f.policy.blocked_ports.is_empty(),
            Dimension::Trackers => f.policy.block_trackers || !f.policy.blocked_trackers.is_empty(),
            Dimension::Bluetooth => f.bluetooth.is_set(),
            Dimension::ChromeRuntime => f.policy.chrome_runtime,
            Dimension::Headless => f.policy.headless_fixes,
            Dimension::NativeToString => f.policy.native_tostring,
        }
    }

    /// Generates a random but coherent identity for `os`, fully determined by
    /// `seed`.
    ///
    /// Randomising fields one at a time yields the mismatches detectors look
    /// for (a Mac with a Direct3D renderer, a Tokyo time zone under an `en-US`
    /// locale), so this draws a whole machine and a whole place and derives
    /// every field from them. It is the builder with these settings
    /// [`Random`](Spoof::Random): user agent, platform, cores, memory, touch
    /// points, vendor, locale, languages, time zone, position, screen, pixel
    /// ratio, colour depth, WebGL, Client Hints, battery, network information,
    /// speech voices and Bluetooth, with [`StealthPolicy::balanced`].
    ///
    /// - **Graphics**: WebGL vendor and renderer strings (and PCI ids) that the
    ///   OS really reports: ANGLE over Direct3D 11 on Windows, ANGLE over Metal
    ///   with an Apple chip on macOS, ANGLE over Mesa or the NVIDIA driver on
    ///   Linux, a Mali or Adreno chip on Android, and `Apple GPU` on iOS.
    /// - **Hardware**: core count, device memory, screen size, colour depth and
    ///   device pixel ratio that machine ships with. A Mac gets its chip's core
    ///   count and its model's screen; a PC's class (integrated, mainstream,
    ///   enthusiast) decides its cores, memory and screens.
    /// - **Place**: a locale, its language list, a time zone it is spoken in, and
    ///   coordinates inside that time zone's main city, so locale, time zone and
    ///   geolocation agree with each other.
    /// - **Software**: a user agent, `navigator.platform`, `navigator.vendor` and
    ///   Client Hints (built the way Chromium builds them) that agree with the OS
    ///   and with the claimed Chromium major version.
    ///
    /// The result passes [`validate`](Fingerprint::validate) without errors or
    /// warnings for every seed the tests try: 1,500 per OS, and edge cases such
    /// as `0` and `u64::MAX`. The noise [`seed`](Fingerprint::seed) is `seed`.
    ///
    /// The same `seed` gives the same identity within one version of this crate.
    /// Adding or changing a table row changes what a seed maps to, so persist
    /// the generated [`Fingerprint`] (it implements `Serialize`), not the seed,
    /// if an identity must outlive an upgrade.
    ///
    /// # Examples
    ///
    /// ```
    /// use seleniumbase_rs_stealth::identity::{Fingerprint, OsType};
    ///
    /// let fp = Fingerprint::randomized(OsType::Macos, 7);
    ///
    /// // The same seed always gives the same identity.
    /// assert_eq!(fp, Fingerprint::randomized(OsType::Macos, 7));
    ///
    /// // It is coherent, with nothing even to warn about.
    /// let report = fp.validate();
    /// assert!(report.is_coherent() && report.warnings.is_empty());
    ///
    /// // A Mac reports an Apple GPU through Metal, never Direct3D.
    /// let renderer = fp
    ///     .webgl()
    ///     .value()
    ///     .and_then(|gl| gl.renderer.as_deref())
    ///     .unwrap_or_default();
    /// assert!(renderer.contains("Metal") && !renderer.contains("Direct3D"));
    ///
    /// // Another seed is another machine.
    /// assert_ne!(fp, Fingerprint::randomized(OsType::Macos, 8));
    /// ```
    ///
    /// # Limitations
    ///
    /// - The claimed Chromium major version comes from a short, fixed window of
    ///   recent releases. Pair the identity with a browser of that era, or
    ///   change `user_agent`, `client_hints` and `core_version` together.
    /// - Client Hints report full versions as `major.0.0.0`, the form the
    ///   user agent itself uses.
    /// - Fonts, media devices and WebRTC addresses are left alone, and the proxy
    ///   is left off. Ask for them with [`Spoof::Random`] on a builder.
    /// - It describes an identity, not a browser. Give it to a browser with
    ///   `session::CdpSessionBuilder::fingerprint`
    ///   (a stealthy Chrome, for every tab), with
    ///   `session::HybridSessionBuilder::fingerprint`
    ///   (HTTP first, Chrome when a site needs it), or with the evasion registry. The
    ///   browser itself stays what it is: a fingerprint of another operating
    ///   system does not change the binary's real behaviour.
    #[must_use]
    pub fn randomized(os: OsType, seed: u64) -> Self {
        Self::randomized_builder(os, seed, None)
    }

    /// Like [`Fingerprint::randomized`], but with the Chromium major fixed to `major`, so the
    /// user agent and Client Hints claim the release that the measured TLS and HTTP/2 of the
    /// identity come from. Safari and iOS have no Chromium major and ignore `major`.
    #[must_use]
    pub fn randomized_with_major(os: OsType, seed: u64, major: u32) -> Self {
        Self::randomized_builder(os, seed, Some(major))
    }

    fn randomized_builder(os: OsType, seed: u64, major: Option<u32>) -> Self {
        let mut builder = Self::builder().os_type(os).seed(seed);
        if let Some(major) = major.filter(|_| os != OsType::Ios) {
            builder = builder.core_version(major);
        }
        builder
            .user_agent(Spoof::Random)
            .platform(Spoof::Random)
            .hardware_concurrency(Spoof::Random)
            .device_memory(Spoof::Random)
            .max_touch_points(Spoof::Random)
            .vendor(Spoof::Random)
            .locale(Spoof::Random)
            .languages(Spoof::Random)
            .accept_languages(Spoof::Random)
            .timezone(Spoof::Random)
            .keyboard_layout(Spoof::Random)
            .geolocation(Spoof::Random)
            .screen_spoof(Spoof::Random)
            .pixel_ratio(Spoof::Random)
            .color_depth(Spoof::Random)
            .media_features(Spoof::Random)
            .webgl(Spoof::Random)
            .client_hints(Spoof::Random)
            .battery(Spoof::Random)
            .connection(Spoof::Random)
            .storage_quota(Spoof::Random)
            .speech_voices(Spoof::Random)
            .bluetooth(Spoof::Random)
            .policy(StealthPolicy::balanced())
            .build()
            .expect("every setting of a drawn persona has a value to draw, and none is Off")
    }

    pub(in crate::identity::fingerprint) fn from_parsed_fields(
        fields: Fields,
    ) -> Result<Self, FingerprintError> {
        FingerprintBuilder::from_fields(fields).build()
    }

    /// The settings that go with a machine of `os` in every preset: a battery,
    /// network information, speech voices and Web Bluetooth where the browser
    /// has them, and none where it has not.
    fn with_machine_extras(builder: FingerprintBuilder, os: OsType) -> FingerprintBuilder {
        if os == OsType::Ios {
            return builder
                .battery(Spoof::Off)
                .connection(Spoof::Off)
                .bluetooth(Spoof::Off)
                .storage_quota(randomize::storage_quota_for(os))
                .media_features(randomize::media_features_for(os))
                .speech_voices(randomize::speech_voices_for(os));
        }
        builder
            .battery(BatteryProfile::default())
            .connection(ConnectionProfile::default())
            .speech_voices(randomize::speech_voices_for(os))
            .bluetooth(matches!(os, OsType::Android | OsType::Macos))
            .storage_quota(randomize::storage_quota_for(os))
            .media_features(randomize::media_features_for(os))
    }

    /// Quick preset for a Windows desktop Chrome profile.
    ///
    /// The Chrome presets claim
    /// [`PRESET_CHROMIUM_MAJOR`](randomize::PRESET_CHROMIUM_MAJOR), the
    /// newest major a randomized identity may claim, in Chrome's frozen user-agent
    /// format. They set no Client Hints; the evasions derive those from the user
    /// agent. Every preset is built with [`StealthPolicy::balanced`] and passes
    /// [`validate`](Fingerprint::validate) without a warning.
    pub fn windows_desktop() -> Self {
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .os_type(OsType::Windows)
                .user_agent(preset_user_agent(
                    "Windows NT 10.0; Win64; x64",
                    randomize::UserAgentForm::Desktop,
                ))
                .platform("Win32")
                .screen(1920, 1080)
                .hardware_concurrency(8)
                .device_memory(8.0)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl((
                    "Google Inc. (NVIDIA)",
                    "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
                )),
            OsType::Windows,
        ))
    }

    /// Quick preset for a Windows desktop Microsoft Edge profile.
    ///
    /// The Windows Chrome preset with Edge's `Edg/` token in the user agent. The
    /// Client Hints name `Microsoft Edge` instead of `Google Chrome`: the
    /// evasions derive them from the user agent, as they do for the Chrome
    /// presets. [`fingerprint!(edge)`](crate::identity::fingerprint) is this preset.
    pub fn edge_desktop() -> Self {
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .os_type(OsType::Windows)
                .user_agent(randomize::edge_user_agent(
                    "Windows NT 10.0; Win64; x64",
                    randomize::PRESET_CHROMIUM_MAJOR,
                ))
                .platform("Win32")
                .screen(1920, 1080)
                .hardware_concurrency(8)
                .device_memory(8.0)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl((
                    "Google Inc. (NVIDIA)",
                    "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
                )),
            OsType::Windows,
        ))
    }

    /// Quick preset for a macOS desktop Chrome profile.
    pub fn macos_desktop() -> Self {
        let webgl = catalog::macos_webgl("Apple M3");
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .os_type(OsType::Macos)
                .user_agent(preset_user_agent(
                    "Macintosh; Intel Mac OS X 10_15_7",
                    randomize::UserAgentForm::Desktop,
                ))
                .platform("MacIntel")
                .screen(1920, 1080)
                .hardware_concurrency(8)
                .device_memory(8.0)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/Los_Angeles")
                .webgl(webgl),
            OsType::Macos,
        ))
    }

    /// Quick preset for a Linux desktop Chrome profile.
    ///
    /// Its WebGL strings are worded the way Chrome words them on Linux, as a
    /// generated Linux identity words them: ANGLE over desktop OpenGL.
    pub fn linux_desktop() -> Self {
        let webgl = catalog::linux_preset_webgl();
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .os_type(OsType::Linux)
                .user_agent(preset_user_agent(
                    "X11; Linux x86_64",
                    randomize::UserAgentForm::Desktop,
                ))
                .platform("Linux x86_64")
                .screen(1920, 1080)
                .hardware_concurrency(8)
                .device_memory(8.0)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/Chicago")
                .webgl(webgl),
            OsType::Linux,
        ))
    }

    /// Quick preset for an Android mobile Chrome profile.
    pub fn android_mobile() -> Self {
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .os_type(OsType::Android)
                // Chrome on Android freezes the version and hides the model in the
                // user agent; the model is only in the Client Hints.
                .user_agent(preset_user_agent(
                    "Linux; Android 10; K",
                    randomize::UserAgentForm::Mobile,
                ))
                .platform("Linux armv8l")
                .screen(412, 915)
                .pixel_ratio(3.0)
                .hardware_concurrency(8)
                .max_touch_points(5)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Qualcomm", "Adreno (TM) 740")),
            OsType::Android,
        ))
    }

    /// Quick preset for an iPhone / Mobile Safari profile.
    ///
    /// Safari 26.0 on iOS 26, whose user agent names the frozen `iPhone OS 18_6`
    /// (WebKit bug 298717); see the Safari table in [`randomize`]. Safari
    /// has no battery, network information, Web Bluetooth, Client Hints or
    /// `navigator.deviceMemory`, so the first four are `Off` and the last is
    /// left out.
    pub fn ios_mobile_safari() -> Self {
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_type(BrowserType::MobileSafari)
                .os_type(OsType::Ios)
                .user_agent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1")
                .platform("iPhone")
                .screen(390, 844)
                .pixel_ratio(3.0)
                .hardware_concurrency(4)
                .max_touch_points(5)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Apple Inc.", "Apple GPU"))
                .vendor("Apple Computer, Inc.")
                .client_hints(Spoof::Off),
            OsType::Ios,
        ))
    }

    /// Builds a preset: the balanced policy, and nothing in it can fail.
    fn preset(builder: FingerprintBuilder) -> Self {
        builder
            .policy(StealthPolicy::balanced())
            .build()
            .expect("a preset gives values only, so it always builds")
    }

    #[cfg(test)]
    pub(super) fn has_random_settings(&self) -> bool {
        has_random(&self.0)
    }
}

/// The user agent of a Chrome preset: Chrome's frozen format on `platform`,
/// claiming [`PRESET_CHROMIUM_MAJOR`](randomize::PRESET_CHROMIUM_MAJOR).
fn preset_user_agent(platform: &str, form: randomize::UserAgentForm) -> String {
    randomize::chromium_user_agent(platform, randomize::PRESET_CHROMIUM_MAJOR, form)
}

/// A change to the policy, applied last by [`FingerprintBuilder::build`].
#[derive(Clone)]
struct PolicyChange(Arc<dyn Fn(StealthPolicy) -> StealthPolicy + Send + Sync>);

impl fmt::Debug for PolicyChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyChange")
    }
}

/// Defines the builder methods of the settings that take any
/// `impl Into<Spoof<T>>`.
macro_rules! setters {
    ($($(#[$doc:meta])* $name:ident: $ty:ty;)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub fn $name(mut self, value: impl Into<Spoof<$ty>>) -> Self {
                self.fields.$name = value.into();
                self
            }
        )*
    };
}

/// Fluent builder for [`Fingerprint`].
///
/// Each setting takes anything that converts to its [`Spoof`]: a plain value is
/// [`Value`](Spoof::Value), and [`Random`](Spoof::Random),
/// [`Natural`](Spoof::Natural) and [`Off`](Spoof::Off) are named. The calls can
/// come in any order, and a later call for the same setting replaces an earlier
/// one. [`build`](Self::build) draws what was asked for at random, checks that
/// every `Off` means something, and returns the fingerprint.
///
/// # Random
///
/// `build` works out the operating system (the explicit one, else the one the
/// user agent names, else Windows) and the place (the region of a given time
/// zone, else of a given locale, else a drawn one), then takes every `Random`
/// setting from one seeded draw of that machine and that place. A random locale
/// agrees with a given time zone, a random position is in that time zone's main
/// city, a random graphics adapter is one the operating system reports. When
/// nothing coherent can be drawn, `build` fails and names the setting.
///
/// [`seed`](Self::seed) makes the draw repeatable. Without it the draw uses
/// fresh entropy, and the seed it used is kept in the fingerprint.
///
/// # Policy
///
/// How the claims are delivered is the [`StealthPolicy`]. [`policy`](Self::policy)
/// gives the base, and [`change_policy`](Self::change_policy) and the shortcuts
/// ([`canvas_noise`](Self::canvas_noise), [`grant_permissions`](Self::grant_permissions)
/// and the others) change it. They are applied after the base, in the order they
/// were called, whatever their order against `policy`. A policy never changes a
/// setting.
///
/// # Examples
///
/// ```
/// use seleniumbase_rs_stealth::identity::fingerprint::{
///     Dimension, Fingerprint, Spoof, StealthPolicy,
/// };
///
/// let fp = Fingerprint::builder()
///     .timezone("Europe/Berlin")
///     .hardware_concurrency(8)
///     .webrtc(Spoof::Off)
///     .policy(StealthPolicy::native_only())
///     .grant_permissions(true)
///     .build()?;
/// assert!(fp.is_masked(Dimension::Timezone) && fp.is_masked(Dimension::Navigator));
/// assert!(fp.policy().native_spoofing && fp.policy().grant_permissions);
///
/// // An `Off` where it means nothing is an error that names the setting.
/// let refused = Fingerprint::builder().timezone(Spoof::Off).build();
/// assert!(refused.is_err());
/// # Ok::<(), seleniumbase_rs_stealth::identity::fingerprint::FingerprintError>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct FingerprintBuilder {
    fields: Fields,
    /// Whether [`browser_type`](Self::browser_type) was called.
    browser_type_set: bool,
    seed: Option<u64>,
    /// The base policy given with [`policy`](Self::policy).
    policy: StealthPolicy,
    /// The changes given with [`change_policy`](Self::change_policy) and the
    /// shortcuts, in order.
    changes: Vec<PolicyChange>,
}

impl FingerprintBuilder {
    /// A builder that starts from `fields`, which are kept as they are.
    pub(in crate::identity::fingerprint) fn from_fields(mut fields: Fields) -> Self {
        let mut policy = fields.policy.clone();
        if let Some(noise) = fields.canvas_noise {
            policy.canvas_noise = noise;
        }
        if let Some(noise) = fields.audio_noise {
            policy.audio_noise = noise;
        }
        if let Some(webrtc_p) = fields.webrtc_policy {
            policy.webrtc_policy = Some(webrtc_p);
        }
        if (fields.webgl_vendor.is_some() || fields.webgl_renderer.is_some())
            && fields.webgl.is_natural()
        {
            fields.webgl = Spoof::Value(WebGl {
                vendor: fields.webgl_vendor.take(),
                renderer: fields.webgl_renderer.take(),
                ..WebGl::default()
            });
        }
        Self {
            seed: fields.seed,
            policy,
            browser_type_set: true,
            fields,
            changes: Vec::new(),
        }
    }

    /// Leaves every setting that asked to be drawn at random to the browser:
    /// a `Random` becomes `Natural`. The payload conversion falls back to it
    /// when a random value cannot be drawn.
    pub(crate) fn without_random(mut self) -> Self {
        fn demote<T>(setting: &mut Spoof<T>) {
            if setting.is_random() {
                *setting = Spoof::Natural;
            }
        }
        let f = &mut self.fields;
        demote(&mut f.user_agent);
        demote(&mut f.platform);
        demote(&mut f.hardware_concurrency);
        demote(&mut f.device_memory);
        demote(&mut f.max_touch_points);
        demote(&mut f.vendor);
        demote(&mut f.oscpu);
        demote(&mut f.product_sub);
        demote(&mut f.build_id);
        demote(&mut f.app_version);
        demote(&mut f.locale);
        demote(&mut f.languages);
        demote(&mut f.accept_languages);
        demote(&mut f.timezone);
        demote(&mut f.keyboard_layout);

        demote(&mut f.screen);
        demote(&mut f.avail_screen);
        demote(&mut f.pixel_ratio);
        demote(&mut f.color_depth);
        demote(&mut f.media_features);

        demote(&mut f.webgl);
        demote(&mut f.media_devices);
        demote(&mut f.geolocation);
        demote(&mut f.fonts);
        demote(&mut f.proxy);
        demote(&mut f.webrtc);
        demote(&mut f.battery);
        demote(&mut f.connection);
        demote(&mut f.storage_quota);

        demote(&mut f.speech_voices);
        demote(&mut f.bluetooth);
        demote(&mut f.client_hints);
        self
    }

    /// Sets the browser persona. When it is not set, [`build`](Self::build)
    /// takes it from a random user agent, and it is Chromium otherwise.
    #[must_use]
    pub fn browser_type(mut self, v: BrowserType) -> Self {
        self.fields.browser_type = v;
        self.browser_type_set = true;
        self
    }

    /// Sets the operating-system persona. When it is not set, [`build`](Self::build)
    /// takes it from a recognised user agent, and it is Windows otherwise.
    #[must_use]
    pub fn os_type(mut self, v: OsType) -> Self {
        self.fields.os_type = Some(v);
        self
    }

    /// Sets the Chromium major version the identity claims. A random user agent
    /// and random Client Hints claim it too.
    #[must_use]
    pub fn core_version(mut self, v: u32) -> Self {
        self.fields.core_version = Some(v);
        self
    }

    /// Sets the seed of the random draws and of the deterministic noise, so the
    /// same calls give the same fingerprint.
    #[must_use]
    pub fn seed(mut self, v: u64) -> Self {
        self.seed = Some(v);
        self
    }

    setters! {
        /// Sets the user agent.
        user_agent: String;
        /// Sets `navigator.platform`.
        platform: String;
        /// Sets `navigator.hardwareConcurrency`.
        hardware_concurrency: u32;
        /// Sets `navigator.deviceMemory`.
        device_memory: f64;
        /// Sets `navigator.maxTouchPoints`.
        max_touch_points: u32;
        /// Sets `navigator.vendor`.
        vendor: String;
        /// Sets `navigator.oscpu` (Firefox persona). It has no random value.
        oscpu: String;
        /// Sets `navigator.productSub`.
        product_sub: String;
        /// Sets `navigator.buildID` (Firefox persona). It has no random value.
        build_id: String;
        /// Sets `navigator.appVersion`.
        app_version: String;
        /// Sets the locale (`navigator.language`). Without
        /// [`languages`](Self::languages), the language list is derived from it.
        locale: String;
        /// Sets `navigator.languages` as a comma-separated list.
        languages: String;
        /// Sets the `Accept-Language` header.
        accept_languages: String;
        /// Sets the IANA time zone.
        timezone: String;
        /// Sets the layout `navigator.keyboard.getLayoutMap()` reports. Without
        /// it, [`build`](Self::build) derives the layout from the
        /// [`locale`](Self::locale) when its language has one everybody uses. It
        /// has no `Off`.
        keyboard_layout: KeyboardLayout;

        /// Sets the available screen size (`screen.availWidth` and
        /// `availHeight`). `(width, height)` works.
        avail_screen: ScreenSize;
        /// Sets the device pixel ratio.
        pixel_ratio: f64;
        /// Sets the colour depth.
        color_depth: u32;
        /// Sets what `matchMedia` and `@media` report about the display and the
        /// user's preferences. It has no `Off`.
        media_features: MediaFeatures;

        /// Sets the WebGL vendor and renderer. `(vendor, renderer)` works.
        webgl: WebGl;
        /// Sets what `enumerateDevices()` lists. `(audio_in, audio_out, video_in)`
        /// and a `Vec` of labelled devices work. `Off` lists none.
        media_devices: MediaDevices;
        /// Sets the position `navigator.geolocation` reports. `(latitude,
        /// longitude)` works. `Off` denies the request; a position answers it
        /// without a prompt. A `Random` position is in the city of the given
        /// time zone or locale; with neither it is in a drawn city, and the
        /// browser's own time zone does not follow it, so draw the
        /// [`timezone`](Self::timezone) with it (`Spoof::Random`).
        geolocation: Geolocation;
        /// Sets the installed fonts.
        fonts: Vec<String>;
        /// Sets the proxy the browser is launched with. It has no random value.
        proxy: ProxyConfig;
        /// Sets the addresses WebRTC reports and turns its leak filter on.
        /// `(public_ip, local_ip)` works. `Off` makes WebRTC unavailable.
        webrtc: WebRtcAddresses;
        /// Sets the Battery Status API profile. `Off` makes it unavailable.
        battery: BatteryProfile;
        /// Sets the Network Information API profile. `Off` makes it unavailable.
        connection: ConnectionProfile;
        /// Sets the quota `navigator.storage.estimate()` reports, in bytes. A
        /// `Random` quota is 60 % of a disk of the machine's kind. It has no `Off`.
        storage_quota: u64;

        /// Sets the synthesized speech voices. `Off` lists none.
        speech_voices: Vec<SpeechVoice>;
        /// Sets Web Bluetooth: `true` has an adapter, `false` has none, `Off`
        /// makes the API unavailable.
        bluetooth: bool;
        /// Sets the User-Agent Client Hints. `Off` makes `navigator.userAgentData`
        /// unavailable.
        client_hints: ClientHints;
    }

    /// Sets the screen size in CSS pixels: the common case of
    /// [`screen_spoof`](Self::screen_spoof).
    #[must_use]
    pub fn screen(mut self, width: u32, height: u32) -> Self {
        self.fields.screen = Spoof::Value(ScreenSize::new(width, height));
        self
    }

    /// Sets the screen size from any [`Spoof<ScreenSize>`]: `Random` draws the
    /// screen of the drawn machine.
    #[must_use]
    pub fn screen_spoof(mut self, value: impl Into<Spoof<ScreenSize>>) -> Self {
        self.fields.screen = value.into();
        self
    }

    /// Sets how many microphones, speakers and cameras `enumerateDevices()`
    /// lists: the common case of [`media_devices`](Self::media_devices).
    #[must_use]
    pub fn media_device_counts(self, audio_in: u32, audio_out: u32, video_in: u32) -> Self {
        self.media_devices(MediaDevices::counts(audio_in, audio_out, video_in))
    }

    /// Keeps `localStorage` between sessions of the profile.
    #[must_use]
    pub fn local_storage(mut self, v: bool) -> Self {
        self.fields.local_storage = v;
        self
    }

    /// Keeps service workers between sessions of the profile.
    #[must_use]
    pub fn save_service_worker(mut self, v: bool) -> Self {
        self.fields.save_service_worker = v;
        self
    }

    /// Sets the URLs the profile opens at start.
    #[must_use]
    pub fn custom_start_urls(mut self, v: Vec<String>) -> Self {
        self.fields.custom_start_urls = v;
        self
    }

    /// Sets extra browser command-line parameters.
    #[must_use]
    pub fn cmd_params(mut self, v: HashMap<String, String>) -> Self {
        self.fields.cmd_params = v;
        self
    }

    /// Sets the humanized input timing configuration.
    #[must_use]
    pub fn humanize(mut self, v: HumanizeConfig) -> Self {
        self.fields.humanize = v;
        self
    }

    /// Sets the base [`StealthPolicy`], such as [`StealthPolicy::balanced`].
    ///
    /// It is a base: the order of this call against the settings does not
    /// matter, and [`change_policy`](Self::change_policy) and the shortcuts apply on
    /// top of it whenever they were called.
    #[must_use]
    pub fn policy(mut self, base: StealthPolicy) -> Self {
        self.policy = base;
        self
    }

    /// Changes the policy after the base has been set. Several calls, and the
    /// shortcuts, run in the order they were made.
    #[must_use]
    pub fn change_policy(
        mut self,
        change: impl Fn(StealthPolicy) -> StealthPolicy + Send + Sync + 'static,
    ) -> Self {
        self.changes.push(PolicyChange(Arc::new(change)));
        self
    }

    /// Sets the WebRTC IP-handling policy the browser is launched with; `None`
    /// passes no flag.
    #[must_use]
    pub fn webrtc_policy(self, policy: impl Into<Option<WebRtcPolicy>>) -> Self {
        let policy = policy.into();
        self.change_policy(move |p| p.webrtc_policy(policy))
    }

    /// Sets the canvas read-back noise.
    #[must_use]
    pub fn canvas_noise(self, noise: CanvasNoise) -> Self {
        self.change_policy(move |p| p.canvas_noise(noise))
    }

    /// Sets the audio read-back noise.
    #[must_use]
    pub fn audio_noise(self, noise: AudioNoise) -> Self {
        self.change_policy(move |p| p.audio_noise(noise))
    }

    /// Delivers the claims through CDP and launch arguments instead of
    /// JavaScript where the browser can, so a page finds no override to inspect.
    #[must_use]
    pub fn native_spoofing(self, on: bool) -> Self {
        self.change_policy(move |p| p.native_spoofing(on))
    }

    /// Grants common permissions at start, so no permission prompt fires.
    #[must_use]
    pub fn grant_permissions(self, on: bool) -> Self {
        self.change_policy(move |p| p.grant_permissions(on))
    }

    /// Blocks the default tracker hosts, or stops blocking.
    #[must_use]
    pub fn block_trackers(self, on: bool) -> Self {
        self.change_policy(move |p| p.block_trackers(on))
    }

    /// Blocks these hosts instead of the default ones.
    #[must_use]
    pub fn blocked_trackers(self, hosts: Vec<String>) -> Self {
        self.change_policy(move |p| p.blocked_trackers(hosts.clone()))
    }

    /// Sets the ports the browser may not reach on the loopback names.
    #[must_use]
    pub fn blocked_ports(self, ports: Vec<u16>) -> Self {
        self.change_policy(move |p| p.blocked_ports(ports.clone()))
    }

    /// Bypasses Content-Security-Policy for the page context, or not.
    #[must_use]
    pub fn disable_csp(self, on: bool) -> Self {
        self.change_policy(move |p| p.disable_csp(on))
    }

    /// Sets how QUIC is handled.
    #[must_use]
    pub fn quic(self, mode: QuicMode) -> Self {
        self.change_policy(move |p| p.quic(mode))
    }

    /// Sets the WebGL unmasked vendor string.
    #[must_use]
    pub fn webgl_vendor(mut self, vendor: impl Into<String>) -> Self {
        let v = vendor.into();
        let current = match self.fields.webgl {
            Spoof::Value(gl) => gl,
            _ => WebGl::default(),
        };
        self.fields.webgl = Spoof::Value(WebGl {
            vendor: Some(v),
            renderer: current.renderer,
            vendor_id: current.vendor_id,
            renderer_id: current.renderer_id,
            extensions: current.extensions,
            max_texture_size: current.max_texture_size,
            shader_precision: current.shader_precision,
        });
        self
    }

    /// Sets the WebGL unmasked renderer string.
    #[must_use]
    pub fn webgl_renderer(mut self, renderer: impl Into<String>) -> Self {
        let r = renderer.into();
        let current = match self.fields.webgl {
            Spoof::Value(gl) => gl,
            _ => WebGl::default(),
        };
        self.fields.webgl = Spoof::Value(WebGl {
            vendor: current.vendor,
            renderer: Some(r),
            vendor_id: current.vendor_id,
            renderer_id: current.renderer_id,
            extensions: current.extensions,
            max_texture_size: current.max_texture_size,
            shader_precision: current.shader_precision,
        });
        self
    }

    /// Sets the Web Audio sample rate in Hz (e.g. 44100 or 48000).
    #[must_use]
    pub fn audio_sample_rate(mut self, rate: u32) -> Self {
        self.fields.audio_sample_rate = Some(rate);
        self
    }

    /// Sets `navigator.languages` from a list of language tags (e.g. `&["en-US", "en"]`).
    #[must_use]
    pub fn languages_list(self, langs: &[impl AsRef<str>]) -> Self {
        let joined = langs
            .iter()
            .map(|s| s.as_ref())
            .collect::<Vec<_>>()
            .join(",");
        self.languages(joined)
    }

    /// Builds the fingerprint.
    ///
    /// The steps are: refuse an `Off` where it means nothing; take the
    /// operating system from a recognised user agent when none was set; draw
    /// every `Random` setting from one seeded draw (see the
    /// [type documentation](Self#random)); derive the language list from a given
    /// locale and `navigator.platform` from a recognised user agent when they
    /// were not given; apply the policy.
    ///
    /// # Errors
    ///
    /// Returns a [`FingerprintError`] naming the setting when an `Off` means
    /// nothing for it, when a `Random` has nothing to draw, or when nothing
    /// coherent with the other settings can be drawn.
    pub fn build(self) -> Result<Fingerprint, FingerprintError> {
        let Self {
            mut fields,
            browser_type_set,
            seed,
            policy,
            changes,
        } = self;

        refuse_useless_off(&fields)?;
        if fields
            .proxy
            .value()
            .is_some_and(|proxy| proxy.host.is_empty())
        {
            return Err(FingerprintError::Incoherent {
                setting: "proxy",
                reason: "the proxy has no host".to_owned(),
            });
        }
        if fields.os_type.is_none() {
            fields.os_type = Some(
                fields
                    .user_agent
                    .as_str()
                    .and_then(os_of_user_agent)
                    .unwrap_or_default(),
            );
        }

        let random = has_random(&fields);
        let seed = seed.unwrap_or_else(|| {
            if random {
                Rng::from_entropy().next_u64()
            } else {
                stable_seed(&fields)
            }
        });
        fields.seed = Some(seed);
        if random {
            draw_random(&mut fields, browser_type_set)?;
        }

        if fields.languages.is_natural()
            && let Some(locale) = fields.locale.as_str()
        {
            fields.languages = Spoof::Value(languages_for_locale(locale));
        }
        if fields.keyboard_layout.is_natural()
            && let Some(layout) = fields.locale.as_str().and_then(KeyboardLayout::for_locale)
        {
            fields.keyboard_layout = Spoof::Value(layout);
        }

        if fields.platform.is_natural() && fields.user_agent.is_value() {
            fields.platform = Spoof::Value(fields.os().platform().to_owned());
        }
        let mut policy = policy;
        if let Some(noise) = fields.canvas_noise {
            policy.canvas_noise = noise;
        }
        if let Some(noise) = fields.audio_noise {
            policy.audio_noise = noise;
        }
        if let Some(webrtc_p) = fields.webrtc_policy {
            policy.webrtc_policy = Some(webrtc_p);
        }
        if (fields.webgl_vendor.is_some() || fields.webgl_renderer.is_some())
            && fields.webgl.is_natural()
        {
            fields.webgl = Spoof::Value(WebGl {
                vendor: fields.webgl_vendor.take(),
                renderer: fields.webgl_renderer.take(),
                ..WebGl::default()
            });
        }
        fields.policy = changes.iter().fold(policy, |p, change| (change.0)(p));
        Ok(Fingerprint(fields))
    }
}

/// Refuses an `Off` for a setting that has no off state.
fn refuse_useless_off(f: &Fields) -> Result<(), FingerprintError> {
    let off = [
        ("user_agent", f.user_agent.is_off()),
        ("platform", f.platform.is_off()),
        ("hardware_concurrency", f.hardware_concurrency.is_off()),
        ("device_memory", f.device_memory.is_off()),
        ("max_touch_points", f.max_touch_points.is_off()),
        ("vendor", f.vendor.is_off()),
        ("oscpu", f.oscpu.is_off()),
        ("product_sub", f.product_sub.is_off()),
        ("build_id", f.build_id.is_off()),
        ("app_version", f.app_version.is_off()),
        ("locale", f.locale.is_off()),
        ("languages", f.languages.is_off()),
        ("accept_languages", f.accept_languages.is_off()),
        ("timezone", f.timezone.is_off()),
        ("keyboard_layout", f.keyboard_layout.is_off()),
        ("screen", f.screen.is_off()),
        ("avail_screen", f.avail_screen.is_off()),
        ("pixel_ratio", f.pixel_ratio.is_off()),
        ("color_depth", f.color_depth.is_off()),
        ("media_features", f.media_features.is_off()),
        ("webgl", f.webgl.is_off()),
        ("fonts", f.fonts.is_off()),
        ("storage_quota", f.storage_quota.is_off()),
        ("proxy", f.proxy.is_off()),
    ];
    match off.iter().find(|(_, is_off)| *is_off) {
        Some((setting, _)) => Err(FingerprintError::OffNotAvailable { setting }),
        None => Ok(()),
    }
}

/// Whether any setting asks to be drawn at random.
fn has_random(f: &Fields) -> bool {
    [
        f.user_agent.is_random(),
        f.platform.is_random(),
        f.hardware_concurrency.is_random(),
        f.device_memory.is_random(),
        f.max_touch_points.is_random(),
        f.vendor.is_random(),
        f.oscpu.is_random(),
        f.product_sub.is_random(),
        f.build_id.is_random(),
        f.app_version.is_random(),
        f.locale.is_random(),
        f.languages.is_random(),
        f.accept_languages.is_random(),
        f.timezone.is_random(),
        f.keyboard_layout.is_random(),
        f.screen.is_random(),
        f.avail_screen.is_random(),
        f.pixel_ratio.is_random(),
        f.color_depth.is_random(),
        f.media_features.is_random(),
        f.webgl.is_random(),
        f.media_devices.is_random(),
        f.geolocation.is_random(),
        f.fonts.is_random(),
        f.proxy.is_random(),
        f.webrtc.is_random(),
        f.battery.is_random(),
        f.connection.is_random(),
        f.storage_quota.is_random(),
        f.speech_voices.is_random(),
        f.bluetooth.is_random(),
        f.client_hints.is_random(),
    ]
    .contains(&true)
}

/// A noise seed derived from the user agent, so a persona that draws nothing at
/// random gets the same noise on every launch.
fn stable_seed(f: &Fields) -> u64 {
    f.user_agent
        .as_str()
        .map_or(DEFAULT_SEED, |ua| fnv1a(ua.as_bytes()))
}

/// Replaces every `Random` setting with the value of one seeded draw.
fn draw_random(f: &mut Fields, browser_type_set: bool) -> Result<(), FingerprintError> {
    reject_random_unsupported_fields(f)?;

    let seed = f.seed.unwrap_or(DEFAULT_SEED);
    let os = f.os();
    let anchor = resolve_place_anchor(f);

    // A given user agent decides the Chromium major the rest claims.
    let ua = f.user_agent.as_str().map(str::to_owned);
    let forced_major = f
        .core_version
        .or_else(|| ua.as_deref().and_then(chrome_major_of));
    let pins = randomize::Pins {
        major: forced_major,
        place: anchor.as_ref().and_then(|(place, _)| *place),
        ..randomize::Pins::default()
    };
    let draw = randomize::draw(os, seed, &pins);

    apply_drawn_identity_fields(f, &draw, os, browser_type_set)?;
    apply_drawn_locale_and_location(f, &draw, anchor.as_ref())?;
    apply_drawn_display_and_media(f, &draw, os, forced_major, ua.as_deref());
    apply_drawn_device_apis(f, &draw, os);
    Ok(())
}

fn reject_random_unsupported_fields(f: &Fields) -> Result<(), FingerprintError> {
    for (setting, random) in [
        ("proxy", f.proxy.is_random()),
        ("oscpu", f.oscpu.is_random()),
        ("build_id", f.build_id.is_random()),
    ] {
        if random {
            return Err(FingerprintError::NoRandomValue { setting });
        }
    }
    Ok(())
}

fn resolve_place_anchor(f: &Fields) -> Option<(Option<&'static catalog::RegionRow>, String)> {
    // The place the draw has to agree with: a given time zone first, then a given locale.
    match (f.timezone.as_str(), f.locale.as_str()) {
        (Some(zone), _) => Some((
            catalog::region_of_timezone(zone),
            format!("time zone '{zone}'"),
        )),
        (None, Some(locale)) => {
            Some((catalog::region_by_tag(locale), format!("locale '{locale}'")))
        }
        (None, None) => None,
    }
}

fn ensure_known_place(
    anchor: Option<&(Option<&'static catalog::RegionRow>, String)>,
    setting: &'static str,
) -> Result<(), FingerprintError> {
    if let Some((None, what)) = anchor {
        return Err(FingerprintError::Incoherent {
            setting,
            reason: format!(
                "the {what} is not in the table of places, so nothing can be drawn to agree with it"
            ),
        });
    }
    Ok(())
}

fn apply_drawn_identity_fields(
    f: &mut Fields,
    draw: &randomize::Draw,
    os: OsType,
    browser_type_set: bool,
) -> Result<(), FingerprintError> {
    let profile = &draw.profile;
    if f.user_agent.is_random() {
        f.user_agent = Spoof::Value(profile.user_agent.clone());
        if !browser_type_set {
            f.browser_type = profile.browser_type;
        }
        if f.core_version.is_none() {
            f.core_version = profile.core_version;
        }
    }
    if f.platform.is_random() {
        f.platform = Spoof::Value(os.platform().to_owned());
    }
    if f.hardware_concurrency.is_random() {
        f.hardware_concurrency = Spoof::Value(profile.cores);
    }
    if f.device_memory.is_random() {
        // Safari has no `navigator.deviceMemory`, so there is nothing to claim.
        f.device_memory = profile.memory_gb.map_or(Spoof::Natural, Spoof::Value);
    }
    if f.max_touch_points.is_random() {
        f.max_touch_points = Spoof::Value(profile.touch_points);
    }
    if f.vendor.is_random() {
        f.vendor = Spoof::Value(profile.vendor.to_owned());
    }
    if f.product_sub.is_random() {
        f.product_sub = Spoof::Value("20030107".to_owned());
    }
    if f.app_version.is_random() {
        let source = f.user_agent.as_str().map(str::to_owned).ok_or_else(|| {
            FingerprintError::Incoherent {
                setting: "app_version",
                reason: "it is the user agent without its Mozilla/ prefix, and the user agent is not set"
                    .to_owned(),
            }
        })?;
        f.app_version = Spoof::Value(source.replacen("Mozilla/", "", 1));
    }
    Ok(())
}

fn apply_drawn_locale_and_location(
    f: &mut Fields,
    draw: &randomize::Draw,
    anchor: Option<&(Option<&'static catalog::RegionRow>, String)>,
) -> Result<(), FingerprintError> {
    if f.locale.is_random() {
        ensure_known_place(anchor, "locale")?;
        f.locale = Spoof::Value(draw.region.tag.to_owned());
    }
    let languages = match f.locale.as_str() {
        Some(locale) => catalog::region_by_tag(locale).map_or_else(
            || languages_for_locale(locale),
            catalog::RegionRow::accept_language,
        ),
        None => {
            if f.languages.is_random() || f.accept_languages.is_random() {
                ensure_known_place(anchor, "languages")?;
            }
            draw.region.accept_language()
        }
    };
    if f.languages.is_random() {
        f.languages = Spoof::Value(languages.clone());
    }
    if f.accept_languages.is_random() {
        f.accept_languages = Spoof::Value(languages);
    }
    if f.timezone.is_random() {
        ensure_known_place(anchor, "timezone")?;
        f.timezone = Spoof::Value(draw.region.timezone.to_owned());
    }
    if f.keyboard_layout.is_random() {
        let locale = f.locale.as_str().unwrap_or(draw.region.tag);
        f.keyboard_layout = KeyboardLayout::for_locale(locale).map_or(Spoof::Natural, Spoof::Value);
    }
    if f.geolocation.is_random() {
        ensure_known_place(anchor, "geolocation")?;
        f.geolocation = Spoof::Value(
            Geolocation::new(draw.position.latitude, draw.position.longitude)
                .accuracy(draw.position.accuracy),
        );
    }
    Ok(())
}

fn apply_drawn_display_and_media(
    f: &mut Fields,
    draw: &randomize::Draw,
    os: OsType,
    forced_major: Option<u32>,
    ua: Option<&str>,
) {
    let profile = &draw.profile;
    if f.screen.is_random() {
        f.screen = Spoof::Value(ScreenSize::new(profile.screen.width, profile.screen.height));
    }
    if f.avail_screen.is_random() {
        let (width, height) = f
            .screen
            .value()
            .map_or((profile.screen.width, profile.screen.height), |size| {
                (size.width, size.height)
            });
        let lost = if os.is_mobile() { 0 } else { TASKBAR_HEIGHT };
        f.avail_screen = Spoof::Value(ScreenSize::new(width, height.saturating_sub(lost)));
    }
    if f.pixel_ratio.is_random() {
        f.pixel_ratio = Spoof::Value(profile.screen.pixel_ratio);
    }
    if f.color_depth.is_random() {
        f.color_depth = Spoof::Value(profile.color_depth);
    }
    if f.media_features.is_random() {
        f.media_features = Spoof::Value(draw.media_features());
    }
    if f.webgl.is_random() {
        f.webgl = Spoof::Value(profile.graphics.clone());
    }
    if f.client_hints.is_random() {
        let hints = match (&profile.client_hints, forced_major, ua) {
            (Some(_), Some(major), Some(ua)) if ua.contains("Edg/") => {
                Some(randomize::edge_hints(major))
            }
            (hints, ..) => hints.clone(),
        };
        f.client_hints = hints.map_or(Spoof::Off, Spoof::Value);
    }
}

fn apply_drawn_device_apis(f: &mut Fields, draw: &randomize::Draw, os: OsType) {
    if f.fonts.is_random() {
        f.fonts = Spoof::Value(draw.fonts());
    }
    if f.media_devices.is_random() {
        f.media_devices = Spoof::Value(draw.media_devices());
    }
    if f.webrtc.is_random() {
        f.webrtc = Spoof::Value(draw.webrtc());
    }
    if f.battery.is_random() {
        f.battery = draw.battery().map_or(Spoof::Off, Spoof::Value);
    }
    if f.connection.is_random() {
        f.connection = draw.connection().map_or(Spoof::Off, Spoof::Value);
    }
    if f.storage_quota.is_random() {
        f.storage_quota = Spoof::Value(draw.storage_quota());
    }
    if f.speech_voices.is_random() {
        f.speech_voices = Spoof::Value(draw.speech_voices());
    }
    if f.bluetooth.is_random() {
        f.bluetooth = draw.bluetooth().map_or(Spoof::Off, Spoof::Value);
    }
    if f.audio_sample_rate.is_none() {
        f.audio_sample_rate = Some(catalog::audio_sample_rate_for(os));
    }
}
