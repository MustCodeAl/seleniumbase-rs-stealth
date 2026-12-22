use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use seleniumbase_rs::sb_cdp::human::humanize::Rng;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::{
    AudioNoise, BatteryProfile, BrowserBrand, BrowserType, CanvasNoise, ClientHints,
    ConnectionProfile, Dimension, FingerprintError, Geolocation, HumanizeConfig, KeyboardLayout,
    MediaDevices, MediaFeatures, OsType, ProxyConfig, QuicMode, ScreenSize, SpeechVoice, Spoof,
    StealthPolicy, WebGl, WebRtcAddresses, WebRtcPolicy, catalog, default_tracker_hosts,
    languages_for_locale, os_of_user_agent, randomize,
};
use super::fields::{
    DEFAULT_SEED, Fields, draw_random, has_random, infer_browser_brand, refuse_useless_off,
    stable_seed,
};
use super::version::{
    AlignmentVersions, BrowserVersion, align_client_hints, aligned_core_version, rewrite_user_agent,
};

/// Tracks whether a caller explicitly pinned the browser version (via
/// `core_version`, `randomized_with_major`, `align_to_*`, or an explicit
/// `user_agent`) rather than inheriting an offline preset or randomized draw.
/// Ignored by equality and serialization so JSON round-trips stay exact.
#[derive(Clone, Copy, Debug, Default)]
struct VersionPin(bool);

impl PartialEq for VersionPin {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Defines the read accessors of [`Fingerprint`], one per setting.
macro_rules! accessors {
    ($($(#[$doc:meta])* $name:ident: $ty:ty;)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub const fn $name(&self) -> &$ty {
                &self.fields.$name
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
pub struct Fingerprint {
    fields: Fields,
    #[serde(skip)]
    #[cfg_attr(test, schemars(skip))]
    version_pinned: VersionPin,
}

/// The fingerprint of a builder with nothing set: every setting `Natural`, with
/// the seed the builder gives it, so it equals `Fingerprint::builder().build()`.
impl Default for Fingerprint {
    fn default() -> Self {
        Self::builder().build().unwrap_or_else(|error| {
            tracing::warn!(%error, "default fingerprint builder failed");
            Self {
                fields: Fields::default(),
                version_pinned: VersionPin(false),
            }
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

const PRESET_DESKTOP_SCREEN_WIDTH: u32 = 1920;
const PRESET_DESKTOP_SCREEN_HEIGHT: u32 = 1080;
const PRESET_ANDROID_SCREEN_WIDTH: u32 = 412;
const PRESET_ANDROID_SCREEN_HEIGHT: u32 = 915;
const PRESET_IOS_SCREEN_WIDTH: u32 = 390;
const PRESET_IOS_SCREEN_HEIGHT: u32 = 844;
const PRESET_DESKTOP_CORES: u32 = 8;
const PRESET_IOS_CORES: u32 = 4;
const PRESET_DESKTOP_MEMORY_GB: f64 = 8.0;
const PRESET_MOBILE_PIXEL_RATIO: f64 = 3.0;
const PRESET_MOBILE_TOUCH_POINTS: u32 = 5;

impl Fingerprint {
    /// Returns a builder for fluent construction.
    pub fn builder() -> FingerprintBuilder {
        FingerprintBuilder::default()
    }

    /// A builder that starts from this fingerprint, to change a setting and
    /// build another.
    #[must_use]
    pub fn to_builder(&self) -> FingerprintBuilder {
        let mut builder = FingerprintBuilder::from_fields(self.fields.clone());
        builder.version_pinned = self.version_pinned.0;
        builder
    }

    /// Returns `true` when the caller explicitly pinned a browser version (via
    /// [`Fingerprint::randomized_with_major`], [`Fingerprint::align_to_browser_version`],
    /// [`FingerprintBuilder::core_version`], or an explicit user agent), or
    /// `false` when the version came from an offline preset or unpinned draw
    /// that live browser sessions may automatically align to the running binary.
    #[must_use]
    pub const fn is_version_pinned(&self) -> bool {
        self.version_pinned.0
    }

    pub(in crate::identity::fingerprint) const fn with_version_pinned(
        mut self,
        pinned: bool,
    ) -> Self {
        self.version_pinned = VersionPin(pinned);
        self
    }

    /// Returns a copy of this fingerprint aligned to a live browser version string.
    ///
    /// Accepts a CDP `Browser.getVersion` product string (for example
    /// `"Chrome/160.0.8190.12"`, `"HeadlessChrome/165.0.8250.3"`, `"Edg/162.0.3400.1"`,
    /// `"Firefox/150.0"`, `"Safari/27.1"`), a full User-Agent string, or a bare
    /// version such as `"160"` or `"165.0.8250.3"`.
    ///
    /// Updates `core_version`, `user_agent` (when spoofed), `app_version` (when
    /// spoofed), and Chromium `client_hints` (recomputing GREASE brands and
    /// high-entropy versions while preserving platform/device fields). Returns
    /// an unchanged clone if `version` cannot be parsed.
    #[must_use]
    pub fn align_to_browser_version(&self, version: &str) -> Self {
        let Some(aligned) = AlignmentVersions::parse(version) else {
            return self.clone();
        };
        self.apply_version_alignment(&aligned)
    }

    /// Returns a copy of this fingerprint aligned to a parsed [`BrowserVersion`].
    #[must_use]
    pub fn align_to_version(&self, version: &BrowserVersion) -> Self {
        let aligned = AlignmentVersions {
            primary: version.clone(),
            opera_major: None,
            chrome_version: None,
        };
        self.apply_version_alignment(&aligned)
    }

    /// Returns a copy of this fingerprint aligned to browser `major` (for
    /// example `160` or `165` for Chrome/Edge/Brave/Vivaldi, or `150` for Firefox).
    #[must_use]
    pub fn align_to_major(&self, major: u32) -> Self {
        if major == 0 {
            return self.clone();
        }
        self.align_to_version(&BrowserVersion::new(major))
    }

    fn apply_version_alignment(&self, aligned: &AlignmentVersions) -> Self {
        let brand = self.browser_brand();
        let browser_type = self.browser_type();
        let mut fields = self.fields.clone();
        fields.core_version =
            aligned_core_version(browser_type, brand, fields.core_version, aligned);
        if let Spoof::Value(ua) = &fields.user_agent {
            let updated_ua = rewrite_user_agent(ua, brand, aligned);
            if fields.app_version.is_value() {
                fields.app_version = Spoof::Value(updated_ua.replacen("Mozilla/", "", 1));
            }
            fields.user_agent = Spoof::Value(updated_ua);
        }
        if browser_type.is_chromium()
            && let Spoof::Value(existing_hints) = &fields.client_hints
        {
            fields.client_hints = Spoof::Value(align_client_hints(existing_hints, brand, aligned));
        }
        Self {
            fields,
            version_pinned: VersionPin(true),
        }
    }

    /// The browser persona.
    #[must_use]
    pub const fn browser_type(&self) -> BrowserType {
        self.fields.browser_type
    }

    /// The specific browser brand this fingerprint represents.
    ///
    /// Returns the explicit brand when set, or infers it from `browser_type`,
    /// `user_agent`, and `client_hints` (e.g. `Edg/` -> [`BrowserBrand::Edge`],
    /// `OPR/` -> [`BrowserBrand::Opera`]).
    #[must_use]
    pub fn browser_brand(&self) -> BrowserBrand {
        if let Some(brand) = self.fields.browser_brand {
            return brand;
        }
        infer_browser_brand(
            self.fields.browser_type,
            self.fields.user_agent.as_str(),
            self.fields.client_hints.value(),
        )
    }

    /// The operating-system persona.
    #[must_use]
    pub const fn os_type(&self) -> OsType {
        self.fields.os()
    }

    /// The Chromium major version the identity claims, if it says.
    #[must_use]
    pub const fn core_version(&self) -> Option<u32> {
        self.fields.core_version
    }

    /// The seed of the deterministic noise and of the random draws.
    ///
    /// It is the one given with [`seed`](FingerprintBuilder::seed). Without
    /// one, it is fresh entropy when a setting was drawn at random, and a value
    /// derived from the user agent otherwise, so the same persona gets the same
    /// noise on every launch.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.fields.seed.unwrap_or(DEFAULT_SEED)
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
        self.fields.local_storage
    }

    /// Whether service workers are kept between sessions of the profile.
    #[must_use]
    pub const fn save_service_worker(&self) -> bool {
        self.fields.save_service_worker
    }

    /// The tracker host block list, defaulting to [`default_tracker_hosts`]
    /// when the policy gives none.
    pub fn tracker_hosts(&self) -> Vec<String> {
        if self.fields.policy.blocked_trackers.is_empty() {
            default_tracker_hosts()
        } else {
            self.fields.policy.blocked_trackers.clone()
        }
    }

    /// The unmasked WebGL vendor string, if set.
    #[must_use]
    pub fn webgl_vendor(&self) -> Option<&str> {
        self.fields
            .webgl
            .value()
            .and_then(|gl| gl.vendor.as_deref())
    }

    /// The unmasked WebGL renderer string, if set.
    #[must_use]
    pub fn webgl_renderer(&self) -> Option<&str> {
        self.fields
            .webgl
            .value()
            .and_then(|gl| gl.renderer.as_deref())
    }

    /// The canvas noise policy.
    #[must_use]
    pub const fn canvas_noise(&self) -> CanvasNoise {
        self.fields.policy.canvas_noise
    }

    /// The audio noise policy.
    #[must_use]
    pub const fn audio_noise(&self) -> AudioNoise {
        self.fields.policy.audio_noise
    }

    /// IP-handling policy applied when WebRTC spoofing is enabled, or `None` if left unconfigured.
    #[must_use]
    pub const fn webrtc_policy(&self) -> Option<WebRtcPolicy> {
        self.fields.policy.webrtc_policy
    }

    /// The Web Audio sample rate in Hz, if configured.
    #[must_use]
    pub const fn audio_sample_rate(&self) -> Option<u32> {
        self.fields.audio_sample_rate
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
        let fields = &self.fields;
        match dimension {
            Dimension::Navigator => [
                fields.user_agent.is_set(),
                fields.platform.is_set(),
                fields.hardware_concurrency.is_set(),
                fields.device_memory.is_set(),
                fields.max_touch_points.is_set(),
                fields.vendor.is_set(),
                fields.oscpu.is_set(),
                fields.product_sub.is_set(),
                fields.build_id.is_set(),
                fields.app_version.is_set(),
            ]
            .contains(&true),
            Dimension::Localization => {
                fields.locale.is_set()
                    || fields.languages.is_set()
                    || fields.accept_languages.is_set()
            }
            Dimension::Timezone => fields.timezone.is_set(),
            Dimension::Keyboard => fields.keyboard_layout.is_set(),

            Dimension::Screen => {
                fields.screen.is_set()
                    || fields.avail_screen.is_set()
                    || fields.pixel_ratio.is_set()
                    || fields.color_depth.is_set()
            }
            Dimension::MediaFeatures => fields.media_features.is_set(),

            Dimension::Graphics => fields.webgl.is_set(),
            Dimension::Fonts => fields.fonts.is_set(),
            Dimension::MediaDevices => fields.media_devices.is_set(),
            Dimension::Geolocation => fields.geolocation.is_set(),
            Dimension::WebRtc => fields.webrtc.is_set() || fields.policy.webrtc_policy.is_some(),
            Dimension::Canvas => fields.policy.canvas_noise.adds_noise(),
            Dimension::Audio => fields.policy.audio_noise.adds_noise(),
            Dimension::Battery => fields.battery.is_set(),
            Dimension::Connection => fields.connection.is_set(),
            Dimension::Storage => fields.storage_quota.is_set(),

            Dimension::Speech => fields.speech_voices.is_set(),
            Dimension::ClientHints => fields.client_hints.is_set(),
            Dimension::Proxy => fields.proxy.is_value(),
            Dimension::Ports => !fields.policy.blocked_ports.is_empty(),
            Dimension::Trackers => {
                fields.policy.block_trackers || !fields.policy.blocked_trackers.is_empty()
            }
            Dimension::Bluetooth => fields.bluetooth.is_set(),
            Dimension::ChromeRuntime => fields.policy.chrome_runtime,
            Dimension::Headless => fields.policy.headless_fixes,
            Dimension::NativeToString => fields.policy.native_tostring,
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
        let builder = builder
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
            .policy(StealthPolicy::balanced());
        #[expect(
            clippy::expect_used,
            reason = "every drawn persona field is Spoof::Random and none is Off, so build cannot fail"
        )]
        builder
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
        if !builder.fields.browser_type.is_chromium() || os == OsType::Ios {
            return builder
                .battery(Spoof::Off)
                .connection(Spoof::Off)
                .bluetooth(Spoof::Off)
                .client_hints(Spoof::Off)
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
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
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
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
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
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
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
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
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
                // Frozen "Android 10; K" token because Chrome UA reduction hides real
                // Android versions and models outside Client Hints.
                .user_agent(preset_user_agent(
                    "Linux; Android 10; K",
                    randomize::UserAgentForm::Mobile,
                ))
                .platform("Linux armv8l")
                .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
                .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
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
                .user_agent(randomize::safari_ios_user_agent())
                .platform("iPhone")
                .screen(PRESET_IOS_SCREEN_WIDTH, PRESET_IOS_SCREEN_HEIGHT)
                .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
                .hardware_concurrency(PRESET_IOS_CORES)
                .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Apple Inc.", "Apple GPU"))
                .vendor("Apple Computer, Inc."),
            OsType::Ios,
        ))
    }

    /// Builds a preset: the balanced policy, and nothing in it can fail.
    #[expect(
        clippy::expect_used,
        reason = "built-in presets only specify concrete valid values and are verified by unit tests"
    )]
    fn preset(builder: FingerprintBuilder) -> Self {
        builder
            .policy(StealthPolicy::balanced())
            .build()
            .expect("a preset gives values only, so it always builds")
            .with_version_pinned(false)
    }

    /// Quick preset for a Windows desktop Mozilla Firefox profile.
    pub fn firefox_desktop() -> Self {
        let oscpu =
            randomize::gecko_oscpu(OsType::Windows).unwrap_or("Windows NT 10.0; Win64; x64");
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_type(BrowserType::Firefox)
                .browser_brand(BrowserBrand::Firefox)
                .os_type(OsType::Windows)
                .core_version(randomize::PRESET_FIREFOX_MAJOR)
                .user_agent(randomize::firefox_user_agent(
                    OsType::Windows,
                    randomize::PRESET_FIREFOX_MAJOR,
                ))
                .platform("Win32")
                .oscpu(oscpu)
                .build_id(randomize::gecko_build_id())
                .vendor("")
                .product_sub("20100101")
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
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

    /// Quick preset for an Android mobile Mozilla Firefox profile.
    pub fn firefox_android() -> Self {
        let oscpu = randomize::gecko_oscpu(OsType::Android).unwrap_or("Linux aarch64");
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_type(BrowserType::Firefox)
                .browser_brand(BrowserBrand::Firefox)
                .os_type(OsType::Android)
                .core_version(randomize::PRESET_FIREFOX_MAJOR)
                .user_agent(randomize::firefox_user_agent(
                    OsType::Android,
                    randomize::PRESET_FIREFOX_MAJOR,
                ))
                .platform(oscpu)
                .oscpu(oscpu)
                .build_id(randomize::gecko_build_id())
                .vendor("")
                .product_sub("20100101")
                .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
                .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Qualcomm", "Adreno (TM) 740")),
            OsType::Android,
        ))
    }

    /// Quick preset for a macOS desktop Apple Safari profile.
    pub fn safari_macos() -> Self {
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_type(BrowserType::Safari)
                .browser_brand(BrowserBrand::Safari)
                .os_type(OsType::Macos)
                .user_agent(randomize::safari_macos_user_agent())
                .platform("MacIntel")
                .vendor("Apple Computer, Inc.")
                .product_sub("20030107")
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/Los_Angeles")
                .webgl(("Apple Inc.", "Apple GPU")),
            OsType::Macos,
        ))
    }

    /// Quick preset for a Windows desktop Brave Browser profile.
    pub fn brave_desktop() -> Self {
        let mut hints = randomize::brave_hints(randomize::PRESET_CHROMIUM_MAJOR);
        hints.platform = "Windows".to_owned();
        hints.platform_version = "15.0.0".to_owned();
        hints.architecture = "x86".to_owned();
        hints.bitness = "64".to_owned();
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_brand(BrowserBrand::Brave)
                .os_type(OsType::Windows)
                .core_version(randomize::PRESET_CHROMIUM_MAJOR)
                .user_agent(randomize::brave_user_agent(
                    "Windows NT 10.0; Win64; x64",
                    randomize::PRESET_CHROMIUM_MAJOR,
                ))
                .platform("Win32")
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl((
                    "Google Inc. (NVIDIA)",
                    "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
                ))
                .client_hints(hints),
            OsType::Windows,
        ))
    }

    /// Quick preset for a Windows desktop Opera Browser profile.
    pub fn opera_desktop() -> Self {
        let mut hints = randomize::opera_hints(
            randomize::PRESET_OPERA_CHROMIUM_MAJOR,
            randomize::PRESET_OPERA_MAJOR,
        );
        hints.platform = "Windows".to_owned();
        hints.platform_version = "15.0.0".to_owned();
        hints.architecture = "x86".to_owned();
        hints.bitness = "64".to_owned();
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_brand(BrowserBrand::Opera)
                .os_type(OsType::Windows)
                .core_version(randomize::PRESET_OPERA_CHROMIUM_MAJOR)
                .user_agent(randomize::opera_user_agent(
                    "Windows NT 10.0; Win64; x64",
                    randomize::PRESET_OPERA_CHROMIUM_MAJOR,
                    randomize::PRESET_OPERA_MAJOR,
                ))
                .platform("Win32")
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl((
                    "Google Inc. (NVIDIA)",
                    "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)",
                ))
                .client_hints(hints),
            OsType::Windows,
        ))
    }

    /// Quick preset for a Windows desktop Vivaldi Browser profile.
    pub fn vivaldi_desktop() -> Self {
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_brand(BrowserBrand::Vivaldi)
                .os_type(OsType::Windows)
                .core_version(randomize::PRESET_CHROMIUM_MAJOR)
                .user_agent(randomize::vivaldi_user_agent(
                    "Windows NT 10.0; Win64; x64",
                    randomize::PRESET_CHROMIUM_MAJOR,
                ))
                .platform("Win32")
                .screen(PRESET_DESKTOP_SCREEN_WIDTH, PRESET_DESKTOP_SCREEN_HEIGHT)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .device_memory(PRESET_DESKTOP_MEMORY_GB)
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

    /// Quick preset for an Android mobile Chrome profile (alias for [`Self::android_mobile`]).
    pub fn chrome_android() -> Self {
        Self::android_mobile()
    }

    /// Quick preset for an iPhone / Mobile Safari profile (alias for [`Self::ios_mobile_safari`]).
    pub fn safari_ios() -> Self {
        Self::ios_mobile_safari()
    }

    /// Quick preset for an Android mobile Microsoft Edge profile.
    pub fn edge_android() -> Self {
        let mut hints = randomize::edge_hints(randomize::PRESET_CHROMIUM_MAJOR);
        hints.platform = "Android".to_owned();
        hints.platform_version = "14.0.0".to_owned();
        hints.architecture = String::new();
        hints.bitness = String::new();
        hints.mobile = true;
        hints.form_factors = vec!["Mobile".to_owned()];
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_brand(BrowserBrand::Edge)
                .os_type(OsType::Android)
                .core_version(randomize::PRESET_CHROMIUM_MAJOR)
                .user_agent(format!(
                    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Mobile Safari/537.36 EdgA/{}.0.0.0",
                    randomize::PRESET_CHROMIUM_MAJOR,
                    randomize::PRESET_CHROMIUM_MAJOR,
                ))
                .platform("Linux armv8l")
                .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
                .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Qualcomm", "Adreno (TM) 740"))
                .client_hints(hints),
            OsType::Android,
        ))
    }

    /// Quick preset for an Android mobile Brave Browser profile.
    pub fn brave_android() -> Self {
        let mut hints = randomize::brave_hints(randomize::PRESET_CHROMIUM_MAJOR);
        hints.platform = "Android".to_owned();
        hints.platform_version = "14.0.0".to_owned();
        hints.architecture = String::new();
        hints.bitness = String::new();
        hints.mobile = true;
        hints.form_factors = vec!["Mobile".to_owned()];
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_brand(BrowserBrand::Brave)
                .os_type(OsType::Android)
                .core_version(randomize::PRESET_CHROMIUM_MAJOR)
                .user_agent(preset_user_agent(
                    "Linux; Android 10; K",
                    randomize::UserAgentForm::Mobile,
                ))
                .platform("Linux armv8l")
                .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
                .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Qualcomm", "Adreno (TM) 740"))
                .client_hints(hints),
            OsType::Android,
        ))
    }

    /// Quick preset for an Android mobile Opera Browser profile.
    pub fn opera_android() -> Self {
        let mut hints = randomize::opera_hints(
            randomize::PRESET_OPERA_CHROMIUM_MAJOR,
            randomize::PRESET_OPERA_MAJOR,
        );
        hints.platform = "Android".to_owned();
        hints.platform_version = "14.0.0".to_owned();
        hints.architecture = String::new();
        hints.bitness = String::new();
        hints.mobile = true;
        hints.form_factors = vec!["Mobile".to_owned()];
        Self::preset(Self::with_machine_extras(
            Self::builder()
                .browser_brand(BrowserBrand::Opera)
                .os_type(OsType::Android)
                .core_version(randomize::PRESET_OPERA_CHROMIUM_MAJOR)
                .user_agent(format!(
                    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Mobile Safari/537.36 OPR/{}.0.0.0",
                    randomize::PRESET_OPERA_CHROMIUM_MAJOR,
                    randomize::PRESET_OPERA_MAJOR,
                ))
                .platform("Linux armv8l")
                .screen(PRESET_ANDROID_SCREEN_WIDTH, PRESET_ANDROID_SCREEN_HEIGHT)
                .pixel_ratio(PRESET_MOBILE_PIXEL_RATIO)
                .hardware_concurrency(PRESET_DESKTOP_CORES)
                .max_touch_points(PRESET_MOBILE_TOUCH_POINTS)
                .locale("en-US")
                .languages("en-US,en;q=0.9")
                .timezone("America/New_York")
                .webgl(("Qualcomm", "Adreno (TM) 740"))
                .client_hints(hints),
            OsType::Android,
        ))
    }

    #[cfg(test)]
    pub(super) fn has_random_settings(&self) -> bool {
        has_random(&self.fields)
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
    /// Whether the caller explicitly pinned a browser version or user agent.
    version_pinned: bool,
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
        let version_pinned = fields.core_version.is_some() || fields.user_agent.is_value();
        Self {
            seed: fields.seed,
            policy,
            browser_type_set: true,
            version_pinned,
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
        let fields = &mut self.fields;
        demote(&mut fields.user_agent);
        demote(&mut fields.platform);
        demote(&mut fields.hardware_concurrency);
        demote(&mut fields.device_memory);
        demote(&mut fields.max_touch_points);
        demote(&mut fields.vendor);
        demote(&mut fields.oscpu);
        demote(&mut fields.product_sub);
        demote(&mut fields.build_id);
        demote(&mut fields.app_version);
        demote(&mut fields.locale);
        demote(&mut fields.languages);
        demote(&mut fields.accept_languages);
        demote(&mut fields.timezone);
        demote(&mut fields.keyboard_layout);

        demote(&mut fields.screen);
        demote(&mut fields.avail_screen);
        demote(&mut fields.pixel_ratio);
        demote(&mut fields.color_depth);
        demote(&mut fields.media_features);

        demote(&mut fields.webgl);
        demote(&mut fields.media_devices);
        demote(&mut fields.geolocation);
        demote(&mut fields.fonts);
        demote(&mut fields.proxy);
        demote(&mut fields.webrtc);
        demote(&mut fields.battery);
        demote(&mut fields.connection);
        demote(&mut fields.storage_quota);

        demote(&mut fields.speech_voices);
        demote(&mut fields.bluetooth);
        demote(&mut fields.client_hints);
        self
    }

    /// Sets the browser persona. When it is not set, [`build`](Self::build)
    /// takes it from [`browser_brand`](Self::browser_brand) or a random user
    /// agent, and it is Chromium otherwise.
    #[must_use]
    pub fn browser_type(mut self, browser_type: BrowserType) -> Self {
        self.fields.browser_type = browser_type;
        self.browser_type_set = true;
        self
    }

    /// Sets the specific browser brand within an engine family.
    ///
    /// When [`browser_type`](Self::browser_type) is not also set explicitly,
    /// [`build`](Self::build) resolves the matching [`BrowserType`] for the
    /// configured OS.
    #[must_use]
    pub const fn browser_brand(mut self, browser_brand: BrowserBrand) -> Self {
        self.fields.browser_brand = Some(browser_brand);
        self
    }

    /// Sets the operating-system persona. When it is not set, [`build`](Self::build)
    /// takes it from a recognised user agent, and it is Windows otherwise.
    #[must_use]
    pub fn os_type(mut self, os_type: OsType) -> Self {
        self.fields.os_type = Some(os_type);
        self
    }

    /// Sets the Chromium major version the identity claims. A random user agent
    /// and random Client Hints claim it too.
    #[must_use]
    pub fn core_version(mut self, version: u32) -> Self {
        self.fields.core_version = Some(version);
        self.version_pinned = true;
        self
    }

    /// Sets the seed of the random draws and of the deterministic noise, so the
    /// same calls give the same fingerprint.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Sets `navigator.userAgent` and pins the browser version against automatic live-browser alignment.
    #[must_use]
    pub fn user_agent(mut self, value: impl Into<Spoof<String>>) -> Self {
        let spoof = value.into();
        if spoof.is_value() {
            self.version_pinned = true;
        }
        self.fields.user_agent = spoof;
        self
    }

    /// Applies the recorded browser identity and GPU fields from a
    /// [`RecordedRendering`](super::super::mimic::RecordedRendering).
    ///
    /// Sets `user_agent`, `platform`, and `webgl` whenever recorded, and sets
    /// `client_hints(Spoof::Off)` when the recorded browser is Firefox or Safari (which do not
    /// send User-Agent Client Hints).
    #[must_use]
    pub fn apply_recording(mut self, recording: &super::super::mimic::RecordedRendering) -> Self {
        if let Some(ua) = &recording.user_agent {
            self = self.user_agent(ua.clone());
        }
        if let Some(platform) = &recording.platform {
            self = self.platform(platform.clone());
        }
        if let (Some(vendor), Some(renderer)) = (&recording.webgl_vendor, &recording.webgl_renderer)
        {
            self = self.webgl((vendor.clone(), renderer.clone()));
        }
        if recording.provenance.browser.starts_with("Firefox/")
            || recording.provenance.browser.starts_with("Safari/")
        {
            self = self.client_hints(Spoof::Off);
        }
        self
    }

    setters! {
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
    pub fn local_storage(mut self, enabled: bool) -> Self {
        self.fields.local_storage = enabled;
        self
    }

    /// Keeps service workers between sessions of the profile.
    #[must_use]
    pub fn save_service_worker(mut self, enabled: bool) -> Self {
        self.fields.save_service_worker = enabled;
        self
    }

    /// Sets the URLs the profile opens at start.
    #[must_use]
    pub fn custom_start_urls(mut self, urls: Vec<String>) -> Self {
        self.fields.custom_start_urls = urls;
        self
    }

    /// Sets extra browser command-line parameters.
    #[must_use]
    pub fn cmd_params(mut self, params: HashMap<String, String>) -> Self {
        self.fields.cmd_params = params;
        self
    }

    /// Sets the humanized input timing configuration.
    #[must_use]
    pub fn humanize(mut self, humanize: HumanizeConfig) -> Self {
        self.fields.humanize = humanize;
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
        let vendor = vendor.into();
        let current = match self.fields.webgl {
            Spoof::Value(gl) => gl,
            _ => WebGl::default(),
        };
        self.fields.webgl = Spoof::Value(WebGl {
            vendor: Some(vendor),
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
        let renderer = renderer.into();
        let current = match self.fields.webgl {
            Spoof::Value(gl) => gl,
            _ => WebGl::default(),
        };
        self.fields.webgl = Spoof::Value(WebGl {
            vendor: current.vendor,
            renderer: Some(renderer),
            vendor_id: current.vendor_id,
            renderer_id: current.renderer_id,
            extensions: current.extensions,
            max_texture_size: current.max_texture_size,
            shader_precision: current.shader_precision,
        });
        self
    }

    /// Sets the Web Audio sample rate in Hz (e.g. `44100` or `48000`), or `None` to clear it.
    #[must_use]
    pub fn audio_sample_rate(mut self, rate: impl Into<Option<u32>>) -> Self {
        self.fields.audio_sample_rate = rate.into();
        self
    }

    /// Sets `navigator.languages` from a list of language tags (e.g. `&["en-US", "en"]`).
    #[must_use]
    pub fn languages_list(self, langs: &[impl AsRef<str>]) -> Self {
        let joined = langs
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join(",");
        self.languages(joined)
    }

    /// Sets the `Accept-Language` header from a list of language tags (e.g. `&["en-US", "en"]`),
    /// assigning descending quality values (`en-US,en;q=0.9`).
    #[must_use]
    pub fn accept_languages_list(self, langs: &[impl AsRef<str>]) -> Self {
        match catalog::accept_language_list_of(langs) {
            Some(header) => self.accept_languages(header),
            None => self,
        }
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
            version_pinned,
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
        if !browser_type_set && let Some(brand) = fields.browser_brand {
            fields.browser_type = brand.browser_type(fields.os());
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
        Ok(Fingerprint {
            fields,
            version_pinned: VersionPin(version_pinned),
        })
    }
}
