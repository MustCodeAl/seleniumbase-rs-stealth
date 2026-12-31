use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::super::mimic::{RecordedRendering, Specimen};
use super::super::{
    AudioNoise, BatteryProfile, BrowserBrand, BrowserType, CanvasNoise, ClientHints,
    ConnectionProfile, FingerprintError, Geolocation, Http3Policy, HumanizeConfig, KeyboardLayout,
    MediaDevices, MediaFeatures, OsType, ProxyConfig, ScreenSize, SpeechVoice, Spoof,
    StealthPolicy, WebGl, WebRtcAddresses, WebRtcPolicy, catalog,
};
use super::build::{
    BuildRequest, ConnectionPinState, PolicyChange, VersionPinState, WebGlPart,
    apply_recording_fields, build_fingerprint_fields, normalize_from_fields, policy_toggle_setters,
    setters, update_webgl_part,
};
use super::fields::{Fields, demote_random_fields};
use super::mimic_resolve::apply_specimen_mimic;

/// Built fields returned by [`FingerprintBuilder`] so `state.rs` can construct
/// [`Fingerprint`] without a module cycle back into `builder.rs`.
pub(super) struct BuiltFingerprintParts {
    pub(super) fields: Fields,
    pub(super) version_pinned: VersionPinState,
    pub(super) connection_explicit: ConnectionPinState,
    pub(super) mimics: BTreeMap<&'static str, Specimen>,
}

/// Fluent builder for [`Fingerprint`](super::Fingerprint).
///
/// Each setting takes anything that converts to its [`Spoof`]: a plain value is
/// [`Value`](Spoof::Value), and [`Random`](Spoof::Random),
/// [`Natural`](Spoof::Natural) and [`Off`](Spoof::Off) are named.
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
/// # Ok::<(), seleniumbase_rs_stealth::identity::fingerprint::FingerprintError>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct FingerprintBuilder {
    fields: Fields,
    browser_type_set: bool,
    version_pinned: bool,
    connection_explicit: bool,
    seed: Option<u64>,
    policy: StealthPolicy,
    changes: Vec<PolicyChange>,
    mimics: BTreeMap<&'static str, Specimen>,
}

impl FingerprintBuilder {
    pub(super) fn from_parts(
        fields: Fields,
        pin: VersionPinState,
        connection_pin: ConnectionPinState,
        mimics: BTreeMap<&'static str, Specimen>,
    ) -> Self {
        let mut builder = Self::from_fields(fields);
        builder.version_pinned = matches!(pin, VersionPinState::Pinned);
        builder.connection_explicit = matches!(connection_pin, ConnectionPinState::Explicit);
        builder.mimics = mimics;
        builder
    }

    pub(super) fn from_parsed_fields(fields: Fields) -> Self {
        let mut builder = Self::from_fields(fields);
        builder.browser_type_set = builder.fields.browser_type != BrowserType::Chromium;
        builder.connection_explicit =
            builder.fields.connection.is_value() || builder.fields.connection.is_off();
        builder
    }

    /// A builder that starts from `fields`, which are kept as they are.
    pub(in crate::identity::fingerprint) fn from_fields(mut fields: Fields) -> Self {
        let (policy, version_pinned) = normalize_from_fields(&mut fields);
        Self {
            seed: fields.seed,
            policy,
            browser_type_set: true,
            version_pinned,
            connection_explicit: false,
            fields,
            changes: Vec::new(),
            mimics: BTreeMap::new(),
        }
    }

    /// Leaves every setting that asked to be drawn at random to the browser.
    pub(crate) fn without_random(mut self) -> Self {
        demote_random_fields(&mut self.fields);
        self
    }

    /// Sets the browser persona.
    #[must_use]
    pub fn browser_type(mut self, browser_type: BrowserType) -> Self {
        self.fields.browser_type = browser_type;
        self.browser_type_set = true;
        self
    }

    /// Sets the specific browser brand within an engine family (also accepts
    /// [`seleniumbase_rs::browser::config::Browser`]).
    #[must_use]
    pub fn browser_brand(mut self, browser_brand: impl Into<BrowserBrand>) -> Self {
        self.fields.browser_brand = Some(browser_brand.into());
        self
    }

    /// Sets the operating-system persona.
    #[must_use]
    pub fn os_type(mut self, os_type: OsType) -> Self {
        self.fields.os_type = Some(os_type);
        self
    }

    /// Sets the Chromium major version the identity claims.
    #[must_use]
    pub fn core_version(mut self, version: u32) -> Self {
        self.fields.core_version = Some(version);
        self.version_pinned = true;
        self
    }

    /// Sets the seed of the random draws and of the deterministic noise.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Sets `navigator.userAgent` and pins the browser version against automatic alignment.
    #[must_use]
    pub fn user_agent(mut self, value: impl Into<Spoof<String>>) -> Self {
        let spoof = value.into();
        if spoof.is_value() || spoof.is_mimic() {
            self.version_pinned = true;
        }
        self.fields.user_agent = spoof;
        self.mimics.remove("user_agent");
        self
    }

    /// Sets every setting supported by `specimen` to [`Spoof::Mimic`].
    #[must_use]
    pub fn mimic(mut self, specimen: impl Into<Specimen>) -> Self {
        let specimen = specimen.into();
        if matches!(specimen, Specimen::Build(_) | Specimen::Rendering(_)) {
            self.version_pinned = true;
        }
        apply_specimen_mimic(&mut self.fields, specimen);
        self
    }

    /// Applies the recorded browser identity and GPU fields from a [`RecordedRendering`].
    #[must_use]
    pub fn apply_recording(mut self, recording: &RecordedRendering) -> Self {
        apply_recording_fields(
            &mut self.fields,
            &mut self.seed,
            &mut self.version_pinned,
            &mut self.mimics,
            recording,
        );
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
        /// Sets `navigator.oscpu` (Firefox persona).
        oscpu: String;
        /// Sets `navigator.productSub`.
        product_sub: String;
        /// Sets `navigator.buildID` (Firefox persona).
        build_id: String;
        /// Sets `navigator.appVersion`.
        app_version: String;
        /// Sets `navigator.globalPrivacyControl`.
        global_privacy_control: bool;
        /// Sets `navigator.doNotTrack` (`"1"`, `"0"`, or `"unspecified"`).
        do_not_track: String;
        /// Sets `navigator.language`.
        locale: String;
        /// Sets `navigator.languages` as a comma-separated list.
        languages: String;
        /// Sets the `Accept-Language` header.
        accept_languages: String;
        /// Sets the IANA time zone.
        timezone: String;
        /// Sets the layout `navigator.keyboard.getLayoutMap()` reports.
        keyboard_layout: KeyboardLayout;
        /// Sets `screen.availWidth` and `screen.availHeight`.
        avail_screen: ScreenSize;
        /// Sets the device pixel ratio.
        pixel_ratio: f64;
        /// Sets the colour depth.
        color_depth: u32;
        /// Sets what `matchMedia` and `@media` report.
        media_features: MediaFeatures;
        /// Sets the WebGL vendor and renderer.
        webgl: WebGl;
        /// Sets what `enumerateDevices()` lists.
        media_devices: MediaDevices;
        /// Sets the position `navigator.geolocation` reports.
        geolocation: Geolocation;
        /// Sets the installed fonts.
        fonts: Vec<String>;
        /// Sets the proxy the browser is launched with.
        proxy: ProxyConfig;
        /// Sets the addresses WebRTC reports.
        webrtc: WebRtcAddresses;
        /// Sets the Battery Status API profile.
        battery: BatteryProfile;

        /// Sets the quota `navigator.storage.estimate()` reports, in bytes.
        storage_quota: u64;
        /// Sets the synthesized speech voices.
        speech_voices: Vec<SpeechVoice>;
        /// Sets Web Bluetooth adapter availability.
        bluetooth: bool;
        /// Sets the User-Agent Client Hints.
        client_hints: ClientHints;
    }

    /// Sets the Network Information API profile (`navigator.connection`).
    #[must_use]
    pub fn connection(mut self, value: impl Into<Spoof<ConnectionProfile>>) -> Self {
        let spoof = value.into();
        self.connection_explicit = spoof.is_value() || spoof.is_off();
        self.fields.connection = spoof;
        self.mimics.remove("connection");
        self
    }

    /// Sets the screen size in CSS pixels.
    #[must_use]
    pub fn screen(mut self, width: u32, height: u32) -> Self {
        self.fields.screen = Spoof::Value(ScreenSize::new(width, height));
        self.mimics.remove("screen");
        self
    }

    /// Sets the screen size from any [`Spoof<ScreenSize>`].
    #[must_use]
    pub fn screen_spoof(mut self, value: impl Into<Spoof<ScreenSize>>) -> Self {
        self.fields.screen = value.into();
        self.mimics.remove("screen");
        self
    }

    /// Sets how many microphones, speakers and cameras `enumerateDevices()` lists.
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

    /// Base delivery/protection profile applied before [`change_policy`](Self::change_policy) overrides.
    #[must_use]
    pub fn policy(mut self, base: StealthPolicy) -> Self {
        self.policy = base;
        self
    }

    /// Changes the policy after the base has been set.
    #[must_use]
    pub fn change_policy(
        mut self,
        change: impl Fn(StealthPolicy) -> StealthPolicy + Send + Sync + 'static,
    ) -> Self {
        self.changes.push(PolicyChange(Arc::new(change)));
        self
    }

    /// Sets the WebRTC IP-handling policy the browser is launched with.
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

    policy_toggle_setters! {
        /// Delivers the claims through CDP and launch arguments instead of JavaScript.
        native_spoofing;
        /// Grants common permissions at start.
        grant_permissions;
        /// Blocks the default tracker hosts, or stops blocking.
        block_trackers;
        /// Bypasses Content-Security-Policy for the page context, or not.
        disable_csp;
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

    /// Sets how QUIC / HTTP/3 is handled.
    #[must_use]
    pub fn quic(self, mode: Http3Policy) -> Self {
        self.change_policy(move |p| p.quic(mode))
    }

    /// Sets the WebGL unmasked vendor string.
    #[must_use]
    pub fn webgl_vendor(mut self, vendor: impl Into<String>) -> Self {
        update_webgl_part(&mut self.fields, WebGlPart::Vendor(vendor.into()));
        self
    }

    /// Sets the WebGL unmasked renderer string.
    #[must_use]
    pub fn webgl_renderer(mut self, renderer: impl Into<String>) -> Self {
        update_webgl_part(&mut self.fields, WebGlPart::Renderer(renderer.into()));
        self
    }

    /// Sets the Web Audio sample rate in Hz, or `None` to clear it.
    #[must_use]
    pub fn audio_sample_rate(mut self, rate: impl Into<Option<u32>>) -> Self {
        self.fields.audio_sample_rate = rate.into();
        self
    }

    /// Sets `navigator.languages` from a list of language tags.
    #[must_use]
    pub fn languages_list(self, langs: &[impl AsRef<str>]) -> Self {
        let joined = langs
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join(",");
        self.languages(joined)
    }

    /// Sets the `Accept-Language` header from a list of language tags.
    #[must_use]
    pub fn accept_languages_list(self, langs: &[impl AsRef<str>]) -> Self {
        match catalog::accept_language_list_of(langs) {
            Some(header) => self.accept_languages(header),
            None => self,
        }
    }

    /// Builds raw parts without materializing [`Spoof::Mimic`] states for tests.
    #[cfg(test)]
    pub(super) fn into_unresolved_parts(mut self) -> BuiltFingerprintParts {
        let policy = self
            .changes
            .iter()
            .fold(self.policy, |p, change| (change.0)(p));
        self.fields.policy = policy;
        BuiltFingerprintParts {
            fields: self.fields,
            version_pinned: if self.version_pinned {
                VersionPinState::Pinned
            } else {
                VersionPinState::Unpinned
            },
            connection_explicit: if self.connection_explicit {
                ConnectionPinState::Explicit
            } else {
                ConnectionPinState::Default
            },
            mimics: self.mimics,
        }
    }

    /// Materializes every setting and validates coherence before creating [`Fingerprint`].
    ///
    /// # Errors
    ///
    /// Returns a [`FingerprintError`] naming the setting when an `Off` means
    /// nothing for it, when a `Random` has nothing to draw, when a [`Mimic`](Spoof::Mimic)
    /// specimen does not match the setting, or when nothing coherent with the
    /// other settings can be drawn.
    pub(super) fn build_parts(self) -> Result<BuiltFingerprintParts, FingerprintError> {
        let connection_explicit = if self.connection_explicit {
            ConnectionPinState::Explicit
        } else {
            ConnectionPinState::Default
        };
        let (fields, version_pinned, mimics) = build_fingerprint_fields(BuildRequest {
            fields: self.fields,
            browser_type_set: self.browser_type_set,
            version_pinned: if self.version_pinned {
                VersionPinState::Pinned
            } else {
                VersionPinState::Unpinned
            },
            seed: self.seed,
            policy: self.policy,
            changes: self.changes,
            mimics: self.mimics,
        })?;
        Ok(BuiltFingerprintParts {
            fields,
            version_pinned,
            connection_explicit,
            mimics,
        })
    }
}
