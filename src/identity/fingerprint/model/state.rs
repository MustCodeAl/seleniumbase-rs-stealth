use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use serde::{Deserialize, Deserializer, Serialize};

use super::super::mimic::{RecordedRendering, Specimen};
use super::super::{
    AudioNoise, BatteryProfile, BrowserBrand, BrowserType, CanvasNoise, ClientHints,
    ConnectionProfile, Dimension, FingerprintError, Geolocation, HumanizeConfig, KeyboardLayout,
    MediaDevices, MediaFeatures, OsType, ProxyConfig, ScreenSize, SpeechVoice, Spoof,
    StealthPolicy, WebGl, WebRtcAddresses, WebRtcPolicy, default_tracker_hosts, randomize,
};
use super::build::{
    ConnectionPin, ConnectionPinState, MimicTrack, VersionPin, VersionPinState, accessors,
    align_fields_version, build_randomized_fields, fields_is_masked, preset_fns,
};
use super::builder::{BuiltFingerprintParts, FingerprintBuilder};
#[cfg(test)]
use super::fields::has_random;
use super::fields::{DEFAULT_SEED, Fields, infer_browser_brand, stable_seed};
use super::mimic_resolve::{
    PersonaHints, apply_specimen_extras, has_mimics, resolve_mimics_in_fields,
};
use super::presets;
use super::version::{AlignmentVersions, BrowserVersion};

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
    pub(super) fields: Fields,
    #[serde(skip)]
    #[cfg_attr(test, schemars(skip))]
    version_pinned: VersionPin,
    #[serde(skip)]
    #[cfg_attr(test, schemars(skip))]
    connection_explicit: ConnectionPin,
    #[serde(skip)]
    #[cfg_attr(test, schemars(skip))]
    mimics: MimicTrack,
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
                connection_explicit: ConnectionPin(false),
                mimics: MimicTrack::default(),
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
        Self::from_parsed_fields(fields).map_err(serde::de::Error::custom)
    }
}

impl Fingerprint {
    fn from_preset_fields(mut fields: Fields) -> Self {
        fields.seed = Some(stable_seed(&fields));
        if fields.keyboard_layout.is_natural()
            && let Some(layout) = fields.locale.as_str().and_then(KeyboardLayout::for_locale)
        {
            fields.keyboard_layout = Spoof::Value(layout);
        }
        fields.policy = StealthPolicy::balanced();
        Self {
            fields,
            version_pinned: VersionPin(false),
            connection_explicit: ConnectionPin(false),
            mimics: MimicTrack::default(),
        }
    }

    /// Returns a builder for fluent construction.
    pub fn builder() -> FingerprintBuilder {
        FingerprintBuilder::default()
    }

    /// A builder that starts from this fingerprint, to change a setting and
    /// build another.
    #[must_use]
    pub fn to_builder(&self) -> FingerprintBuilder {
        FingerprintBuilder::from_parts(
            self.fields.clone(),
            if self.version_pinned.0 {
                VersionPinState::Pinned
            } else {
                VersionPinState::Unpinned
            },
            if self.connection_explicit.0 {
                ConnectionPinState::Explicit
            } else {
                ConnectionPinState::Default
            },
            self.mimics.0.clone(),
        )
    }

    /// Builds a coherent [`Fingerprint`] mimicking a named [`Specimen`] with [`StealthPolicy::balanced`].
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError`] if the mimicked configuration cannot be materialized.
    #[doc(alias = "from_mimic")]
    pub fn from_specimen(specimen: impl Into<Specimen>) -> Result<Self, FingerprintError> {
        Self::build_from_specimen(specimen.into(), None)
    }

    /// Like [`Fingerprint::from_specimen`], with an explicit deterministic `seed`.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError`] if the mimicked configuration cannot be materialized.
    pub fn from_specimen_with_seed(
        specimen: impl Into<Specimen>,
        seed: u64,
    ) -> Result<Self, FingerprintError> {
        Self::build_from_specimen(specimen.into(), Some(seed))
    }

    fn build_from_specimen(
        specimen: Specimen,
        seed: Option<u64>,
    ) -> Result<Self, FingerprintError> {
        let mut fields = Fields::default();
        apply_specimen_extras(&mut fields, specimen);
        let mut builder = FingerprintBuilder::from_parsed_fields(fields)
            .policy(StealthPolicy::balanced())
            .mimic(specimen);
        if let Some(seed) = seed {
            builder = builder.seed(seed);
        }
        builder.build()
    }

    /// Returns whether any field still holds an unresolved [`Spoof::Mimic`].
    #[must_use]
    pub fn has_mimics(&self) -> bool {
        has_mimics(&self.fields)
    }

    /// Returns the [`Specimen`] that `setting` mimicked when built, if any.
    #[must_use]
    pub fn mimic_of(&self, setting: &str) -> Option<Specimen> {
        self.mimics.0.get(setting).copied()
    }

    /// Materializes any unresolved [`Spoof::Mimic`] fields on this fingerprint using `seed`.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError::Incoherent`] if a setting's [`Specimen`] kind is incompatible.
    pub fn resolve_mimics(&self, seed: u64) -> Result<Self, FingerprintError> {
        if !has_mimics(&self.fields) {
            return Ok(self.clone());
        }
        let mut fields = self.fields.clone();
        let mut mimics = self.mimics.0.clone();
        let hints = PersonaHints {
            browser_type_set: fields.browser_type != BrowserType::Chromium,
            os_type_set: fields.os_type.is_some(),
        };
        resolve_mimics_in_fields(&mut fields, &mut mimics, seed, hints)?;
        Ok(Self {
            fields,
            version_pinned: self.version_pinned,
            connection_explicit: self.connection_explicit,
            mimics: MimicTrack(mimics),
        })
    }

    pub(crate) fn resolved_mimics_cow(&self) -> std::borrow::Cow<'_, Self> {
        if !self.has_mimics() {
            return std::borrow::Cow::Borrowed(self);
        }
        match self.resolve_mimics(self.seed()) {
            Ok(resolved) => std::borrow::Cow::Owned(resolved),
            Err(error) => {
                tracing::warn!(%error, "failed to resolve mimic specimen; keeping unresolved fingerprint");
                std::borrow::Cow::Borrowed(self)
            }
        }
    }

    #[cfg(feature = "client")]
    pub(crate) fn resolved_mimics_owned(self) -> Self {
        if self.has_mimics() {
            self.resolved_mimics_cow().into_owned()
        } else {
            self
        }
    }

    /// Returns a copy updated with the recorded identity and GPU fields from `recording`.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError`] if rebuilding the updated fingerprint fails.
    pub fn with_recorded_rendering(
        &self,
        recording: &RecordedRendering,
    ) -> Result<Self, FingerprintError> {
        self.to_builder().apply_recording(recording).build()
    }

    /// Returns `true` when the caller explicitly pinned a browser version.
    #[must_use]
    pub const fn is_version_pinned(&self) -> bool {
        self.version_pinned.0
    }

    /// Returns `true` when the caller explicitly configured `navigator.connection`.
    #[must_use]
    pub const fn has_explicit_connection(&self) -> bool {
        self.connection_explicit.0
    }

    pub(in crate::identity::fingerprint) const fn with_version_pin(
        mut self,
        pin: VersionPinState,
    ) -> Self {
        self.version_pinned = VersionPin(matches!(pin, VersionPinState::Pinned));
        self
    }

    /// Returns a copy of this fingerprint aligned to a live browser version string.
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

    /// Returns a copy of this fingerprint aligned to browser `major`.
    #[must_use]
    pub fn align_to_major(&self, major: u32) -> Self {
        BrowserVersion::align_major(self, major, Self::align_to_version)
    }

    fn apply_version_alignment(&self, aligned: &AlignmentVersions) -> Self {
        let mut fields = self.fields.clone();
        align_fields_version(
            &mut fields,
            self.browser_type(),
            self.browser_brand(),
            aligned,
        );
        Self {
            fields,
            version_pinned: VersionPin(true),
            connection_explicit: self.connection_explicit,
            mimics: self.mimics.clone(),
        }
    }

    /// The browser persona.
    #[must_use]
    pub const fn browser_type(&self) -> BrowserType {
        self.fields.browser_type
    }

    /// The specific browser brand this fingerprint represents.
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
        /// `navigator.globalPrivacyControl`.
        global_privacy_control: Spoof<bool>;
        /// `navigator.doNotTrack`.
        do_not_track: Spoof<String>;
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
        /// What `matchMedia` and `@media` report about the display and preferences.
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
        /// Web Bluetooth: `Value(true)` has an adapter, `Value(false)` has none.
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
    #[must_use]
    pub fn is_masked(&self, dimension: Dimension) -> bool {
        fields_is_masked(&self.fields, dimension)
    }

    /// Generates a random coherent desktop identity for the current host OS using OS entropy.
    #[must_use]
    pub fn random() -> Self {
        let os = if cfg!(target_os = "macos") {
            OsType::Macos
        } else if cfg!(target_os = "windows") {
            OsType::Windows
        } else {
            OsType::Linux
        };
        let seed = RandomState::new().build_hasher().finish();
        Self::randomized(os, seed)
    }

    /// Generates a random but coherent identity for `os`, fully determined by `seed`.
    #[must_use]
    pub fn randomized(os: OsType, seed: u64) -> Self {
        Self::randomized_builder(None, os, seed, None)
    }

    /// Like [`Fingerprint::randomized`], with the Chromium major fixed to `major`.
    #[must_use]
    pub fn randomized_with_major(os: OsType, seed: u64, major: u32) -> Self {
        Self::randomized_builder(None, os, seed, Some(major))
    }

    /// Like [`Fingerprint::randomized`], synthesizing a coherent persona for a specific
    /// [`BrowserBrand`] (also accepts [`seleniumbase_rs::browser::config::Browser`]).
    #[must_use]
    pub fn randomized_for_brand(brand: impl Into<BrowserBrand>, os: OsType, seed: u64) -> Self {
        Self::randomized_builder(Some(brand.into()), os, seed, None)
    }

    /// Like [`Fingerprint::randomized_for_brand`], pinned to `major`.
    #[must_use]
    pub fn randomized_for_brand_with_major(
        brand: impl Into<BrowserBrand>,
        os: OsType,
        seed: u64,
        major: u32,
    ) -> Self {
        let brand = brand.into();
        if brand == BrowserBrand::Opera {
            return Self::randomized_opera(os, seed, randomize::PRESET_OPERA_CHROMIUM_MAJOR, major);
        }
        Self::randomized_builder(Some(brand), os, seed, Some(major))
    }

    /// Synthesizes a randomized Opera persona pinned to an explicit Chromium core major and Opera
    /// `OPR/` major.
    #[must_use]
    pub fn randomized_opera(os: OsType, seed: u64, chrome_major: u32, opera_major: u32) -> Self {
        let base =
            Self::randomized_builder(Some(BrowserBrand::Opera), os, seed, Some(chrome_major));
        base.align_to_browser_version(&format!(
            "Chrome/{chrome_major}.0.0.0 OPR/{opera_major}.0.0.0"
        ))
    }

    fn randomized_builder(
        brand: Option<BrowserBrand>,
        os: OsType,
        seed: u64,
        major: Option<u32>,
    ) -> Self {
        let pinned = major.is_some_and(|_| os != OsType::Ios);
        let fields = build_randomized_fields(brand, os, seed, major);
        Self {
            fields,
            version_pinned: VersionPin(pinned),
            connection_explicit: ConnectionPin(false),
            mimics: MimicTrack::default(),
        }
    }

    pub(in crate::identity::fingerprint) fn from_parsed_fields(
        fields: Fields,
    ) -> Result<Self, FingerprintError> {
        FingerprintBuilder::from_parsed_fields(fields).build()
    }

    #[cfg(test)]
    pub(super) fn has_random_settings(&self) -> bool {
        has_random(&self.fields)
    }

    preset_fns! {
        /// Quick preset for a Windows desktop Chrome profile.
        windows_desktop;
        /// Quick preset for a Windows desktop Microsoft Edge profile.
        edge_desktop;
        /// Quick preset for a macOS desktop Chrome profile.
        macos_desktop;
        /// Quick preset for a Linux desktop Chrome profile.
        linux_desktop;
        /// Quick preset for an Android mobile Chrome profile.
        android_mobile;
        /// Quick preset for an iPhone / Mobile Safari profile.
        ios_mobile_safari;
        /// Quick preset for a Windows desktop Mozilla Firefox profile.
        firefox_desktop;
        /// Quick preset for an Android mobile Mozilla Firefox profile.
        firefox_android;
        /// Quick preset for a macOS desktop Apple Safari profile.
        safari_macos;
        /// Quick preset for a Windows desktop Brave Browser profile.
        brave_desktop;
        /// Quick preset for a Windows desktop Opera Browser profile.
        opera_desktop;
        /// Quick preset for a Windows desktop Vivaldi Browser profile.
        vivaldi_desktop;
        /// Quick preset for an Android mobile Microsoft Edge profile.
        edge_android;
        /// Quick preset for an Android mobile Brave Browser profile.
        brave_android;
        /// Quick preset for an Android mobile Opera Browser profile.
        opera_android;
    }

    /// Quick preset for an Android mobile Chrome profile (alias for [`Self::android_mobile`]).
    pub fn chrome_android() -> Self {
        Self::android_mobile()
    }

    /// Quick preset for an iPhone / Mobile Safari profile (alias for [`Self::ios_mobile_safari`]).
    pub fn safari_ios() -> Self {
        Self::ios_mobile_safari()
    }

    pub(super) fn from_built_parts(parts: BuiltFingerprintParts) -> Self {
        Self {
            fields: parts.fields,
            version_pinned: VersionPin(matches!(parts.version_pinned, VersionPinState::Pinned)),
            connection_explicit: ConnectionPin(matches!(
                parts.connection_explicit,
                ConnectionPinState::Explicit
            )),
            mimics: MimicTrack(parts.mimics),
        }
    }
}

impl TryFrom<FingerprintBuilder> for Fingerprint {
    type Error = FingerprintError;

    fn try_from(builder: FingerprintBuilder) -> Result<Self, Self::Error> {
        Ok(Self::from_built_parts(builder.build_parts()?))
    }
}
