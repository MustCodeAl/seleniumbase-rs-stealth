//! Unified JSON-serializable profile fingerprint and hardware/display metadata models.
//!
//! [`ProfileFingerprint`] exposes flat, API-aligned field names (`user_agent`,
//! `platform`, `languages`, `hardware_concurrency`, `device_memory`,
//! `webgl_vendor`, `webgl_renderer`, `canvas_noise`, `audio_noise`,
//! `webrtc_policy`) and converts cleanly to and from core [`Fingerprint`].

use serde::{Deserialize, Serialize};

use super::randomize::{Locale, PRESET_CHROMIUM_MAJOR};
use super::settings::{DynamicRange, TASKBAR_HEIGHT};
use super::{
    AudioNoise, BatteryProfile, BrowserBrand, BrowserType, CanvasNoise, ColorGamut, ColorScheme,
    ConnectionProfile, Fingerprint, FingerprintBuilder, FingerprintError, MediaFeatures, OsType,
    SpeechVoice, Spoof, WebGl, WebRtcPolicy,
};

mod align;
mod hints_display;
mod metadata;
mod serde_helpers;

pub use self::hints_display::{ClientHintsHighEntropy, DisplayMetadata};
pub use self::metadata::{
    AudioDynamicsCompressor, AudioMetadata, BatteryMetadata, GpuMetadata, HdrMode, MediaDeviceInfo,
    MediaDeviceMetadata, NetworkMetadata, ReducedMotion, ScreenOrientation, ScreenOrientationType,
    WebGlParameters, WebGpuLimits, WebGpuMetadata,
};
use self::metadata::{
    DEFAULT_AVAIL_SCREEN_HEIGHT, DEFAULT_COLOR_DEPTH_BITS, DEFAULT_HARDWARE_CONCURRENCY,
    DEFAULT_SCREEN_HEIGHT, DEFAULT_SCREEN_WIDTH, DESKTOP_AUDIO_SAMPLE_RATE_HZ,
    LINUX_ANDROID_AUDIO_SAMPLE_RATE_HZ,
};
pub(crate) use self::metadata::{DEFAULT_DEVICE_MEMORY_GB, DEFAULT_MOBILE_TOUCH_POINTS};
use self::serde_helpers::{
    deserialize_audio_noise_opt, deserialize_browser_type_opt, deserialize_canvas_noise_opt,
    deserialize_color_gamut_opt, deserialize_languages, deserialize_os_type_opt,
    deserialize_webrtc_policy_opt,
};

/// Unified profile fingerprint matching the `Fingerprint` API methods.
///
/// This struct uses the exact, idiomatic names from the [`Fingerprint`] API
/// (`user_agent`, `platform`, `languages`, `hardware_concurrency`, `device_memory`,
/// `webgl_vendor`, `webgl_renderer`, `canvas_noise`, `audio_noise`, `webrtc_policy`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProfileFingerprint {
    /// Operating system persona.
    #[serde(default, deserialize_with = "deserialize_os_type_opt")]
    pub os: Option<OsType>,

    /// Browser persona.
    #[serde(default, deserialize_with = "deserialize_browser_type_opt")]
    pub browser: Option<BrowserType>,

    /// Specific browser brand within an engine family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_brand: Option<BrowserBrand>,

    /// `navigator.oscpu` override (Firefox).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oscpu: Option<String>,

    /// `navigator.buildID` override (Firefox).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,

    /// `navigator.vendor` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,

    /// `navigator.productSub` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_sub: Option<String>,

    /// `navigator.userAgent` and the `User-Agent` HTTP header.
    #[serde(default)]
    pub user_agent: Option<String>,

    /// `navigator.platform`.
    #[serde(default)]
    pub platform: Option<String>,

    /// `navigator.languages`. Accepts both JSON arrays `["en-US", "en"]` and
    /// comma-separated strings `"en-US,en"`.
    #[serde(default, deserialize_with = "deserialize_languages")]
    pub languages: Vec<String>,

    /// `navigator.hardwareConcurrency` (logical CPU core count).
    #[serde(default)]
    pub hardware_concurrency: Option<u32>,

    /// `navigator.deviceMemory` (RAM in GB).
    #[serde(default)]
    pub device_memory: Option<f64>,

    /// WebGL vendor string.
    #[serde(default)]
    pub webgl_vendor: Option<String>,

    /// WebGL renderer string.
    #[serde(default)]
    pub webgl_renderer: Option<String>,

    /// WebGL supported extensions.
    #[serde(default)]
    pub webgl_extensions: Vec<String>,

    /// Canvas noise policy.
    #[serde(default, deserialize_with = "deserialize_canvas_noise_opt")]
    pub canvas_noise: Option<CanvasNoise>,

    /// Audio context noise policy.
    #[serde(default, deserialize_with = "deserialize_audio_noise_opt")]
    pub audio_noise: Option<AudioNoise>,

    /// WebRTC IP handling policy.
    #[serde(default, deserialize_with = "deserialize_webrtc_policy_opt")]
    pub webrtc_policy: Option<WebRtcPolicy>,

    /// Screen color gamut (`srgb`, `p3`, `rec2020`).
    #[serde(default, deserialize_with = "deserialize_color_gamut_opt")]
    pub color_gamut: Option<ColorGamut>,

    /// Whether display supports High Dynamic Range.
    #[serde(default)]
    pub hdr: Option<bool>,

    /// Web Audio sample rate in Hz.
    #[serde(default)]
    pub audio_sample_rate: Option<u32>,

    /// Installed / enumerated font list.
    #[serde(default)]
    pub fonts: Vec<String>,

    /// Screen viewport width in CSS pixels.
    #[serde(default)]
    pub screen_width: Option<u32>,

    /// Screen viewport height in CSS pixels.
    #[serde(default)]
    pub screen_height: Option<u32>,

    /// Available screen width excluding dock/taskbar.
    #[serde(default)]
    pub avail_width: Option<u32>,

    /// Available screen height excluding dock/taskbar.
    #[serde(default)]
    pub avail_height: Option<u32>,

    /// Screen device pixel ratio.
    #[serde(default)]
    pub device_pixel_ratio: Option<f64>,

    /// Screen color depth.
    #[serde(default)]
    pub color_depth: Option<u32>,

    #[serde(default)]
    pub screen_orientation: Option<ScreenOrientation>,

    /// IANA time zone identifier (e.g. `America/New_York`, `Europe/Berlin`).
    #[serde(default)]
    pub timezone: Option<String>,

    #[serde(default)]
    pub client_hints: Option<ClientHintsHighEntropy>,

    /// Whether Client Hints were explicitly turned off (`Spoof::Off`), even on Chromium.
    #[serde(default)]
    pub client_hints_disabled: bool,

    /// Battery status.
    #[serde(default)]
    pub battery: Option<BatteryMetadata>,

    /// Network connection info.
    #[serde(default)]
    pub network: Option<NetworkMetadata>,

    /// Deterministic seed used for noise and identity generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,

    /// Optional canvas noise amplitude override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas_noise_amplitude: Option<f64>,

    /// Optional audio noise amplitude override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_noise_amplitude: Option<f64>,

    /// Optional `DOMRect` jitter amplitude override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dom_rect_jitter: Option<f64>,

    /// Optional font metrics jitter amplitude override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_metrics_jitter: Option<f64>,

    /// Whether WebGPU spoofing is enabled.
    #[serde(default = "default_true")]
    pub webgpu_enabled: bool,

    /// `navigator.maxTouchPoints` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_touch_points: Option<u32>,

    /// `navigator.doNotTrack` override (`"1"`, `"0"`, `"unspecified"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub do_not_track: Option<String>,

    /// `navigator.globalPrivacyControl` override (`false` by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_privacy_control: Option<bool>,

    /// `navigator.pdfViewerEnabled` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_viewer_enabled: Option<bool>,

    /// CSS `prefers-color-scheme` media feature override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_scheme: Option<ColorScheme>,

    /// CSS `prefers-reduced-motion` media feature override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduced_motion: Option<ReducedMotion>,

    /// Synthetic `window.speechSynthesis.getVoices()` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub speech_voices: Vec<SpeechVoice>,

    /// Deterministic sub-millisecond jitter amplitude for `performance.now()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance_jitter_ms: Option<f64>,

    /// Whether `Worker` / `SharedWorker` navigator consistency spoofing is enabled.
    #[serde(default = "default_true")]
    pub worker_spoofing: bool,

    /// Optional independent seed for 2D/Offscreen canvas noise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas_seed: Option<u64>,

    /// Optional independent seed for Web Audio noise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_seed: Option<u64>,

    /// Optional `StorageManager.estimate().quota` in GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_quota_gb: Option<u64>,

    /// Optional browser chrome height offset in CSS pixels (`outerHeight - innerHeight` & `MouseEvent.screenY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_chrome_height: Option<u32>,

    /// Optional minimum `window.history.length` reported on fresh tabs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_min_length: Option<u32>,
}

const GIBIBYTE_BYTES: u64 = 1_073_741_824;

const fn default_true() -> bool {
    true
}

impl Default for ProfileFingerprint {
    fn default() -> Self {
        Self {
            os: Some(OsType::Windows),
            browser: Some(BrowserType::Chromium),
            browser_brand: None,
            oscpu: None,
            build_id: None,
            vendor: None,
            product_sub: None,
            user_agent: None,
            platform: None,
            languages: vec!["en-US".to_owned(), "en".to_owned()],
            hardware_concurrency: Some(DEFAULT_HARDWARE_CONCURRENCY),
            device_memory: Some(DEFAULT_DEVICE_MEMORY_GB),
            webgl_vendor: None,
            webgl_renderer: None,
            webgl_extensions: Vec::new(),
            canvas_noise: Some(CanvasNoise::Persistent),
            audio_noise: Some(AudioNoise::Persistent),
            webrtc_policy: Some(WebRtcPolicy::DisableNonProxiedUdp),
            color_gamut: Some(ColorGamut::Srgb),
            hdr: Some(false),
            audio_sample_rate: Some(DESKTOP_AUDIO_SAMPLE_RATE_HZ),
            fonts: Vec::new(),
            screen_width: Some(DEFAULT_SCREEN_WIDTH),
            screen_height: Some(DEFAULT_SCREEN_HEIGHT),
            avail_width: Some(DEFAULT_SCREEN_WIDTH),
            avail_height: Some(DEFAULT_AVAIL_SCREEN_HEIGHT),
            device_pixel_ratio: Some(1.0),
            color_depth: Some(DEFAULT_COLOR_DEPTH_BITS),
            screen_orientation: Some(ScreenOrientation::default()),
            timezone: Some("America/New_York".to_owned()),
            client_hints: None,
            client_hints_disabled: false,
            battery: Some(BatteryMetadata::default()),
            network: Some(NetworkMetadata::default()),
            seed: None,
            canvas_noise_amplitude: None,
            audio_noise_amplitude: None,
            dom_rect_jitter: None,
            font_metrics_jitter: None,
            webgpu_enabled: true,
            max_touch_points: None,
            do_not_track: None,
            global_privacy_control: None,
            pdf_viewer_enabled: None,
            color_scheme: None,
            reduced_motion: None,
            speech_voices: Vec::new(),
            performance_jitter_ms: None,
            worker_spoofing: true,
            canvas_seed: None,
            audio_seed: None,
            storage_quota_gb: None,
            outer_chrome_height: None,
            history_min_length: None,
        }
    }
}

fn parse_languages_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|part| part.split(';').next().unwrap_or(part).trim())
        .filter(|part| !part.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn chrome_major_from_ua(ua: &str) -> Option<u32> {
    super::UserAgentInfo::parse(ua).chromium_major()
}

fn extract_client_hints(fp: &Fingerprint) -> Option<ClientHintsHighEntropy> {
    if fp.client_hints().is_off() || !fp.browser_type().is_chromium() {
        return None;
    }
    if let Some(ch) = fp.client_hints().value() {
        return Some(ClientHintsHighEntropy::from_core(ch));
    }
    let ua = fp.user_agent().as_str();
    let major = fp
        .core_version()
        .or_else(|| ua.and_then(chrome_major_from_ua))
        .unwrap_or(PRESET_CHROMIUM_MAJOR);
    Some(ClientHintsHighEntropy::for_brand(
        fp.os_type(),
        fp.browser_brand(),
        major,
    ))
}

impl ProfileFingerprint {
    /// Builds an idiomatic [`Fingerprint`] from this profile.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError`] if the settings contain contradictory values
    /// or cannot be validated.
    pub fn to_fingerprint(&self) -> Result<Fingerprint, FingerprintError> {
        let mut builder = Fingerprint::builder();

        if let Some(os) = self.os {
            builder = builder.os_type(os);
        }
        if let Some(touch_points) = self.max_touch_points {
            builder = builder.max_touch_points(touch_points);
        } else if let Some(os) = self.os {
            builder = builder.max_touch_points(if os.is_mobile() {
                DEFAULT_MOBILE_TOUCH_POINTS
            } else {
                0
            });
        }
        if let Some(browser) = self.browser {
            builder = builder.browser_type(browser);
        }
        if let Some(brand) = self.browser_brand {
            builder = builder.browser_brand(brand);
        }
        if let Some(oscpu) = &self.oscpu {
            builder = builder.oscpu(oscpu.as_str());
        }
        if let Some(build_id) = &self.build_id {
            builder = builder.build_id(build_id.as_str());
        }
        if let Some(vendor) = &self.vendor {
            builder = builder.vendor(vendor.as_str());
        }
        if let Some(product_sub) = &self.product_sub {
            builder = builder.product_sub(product_sub.as_str());
        }
        if let Some(seed) = self.seed {
            builder = builder.seed(seed);
        }
        if let Some(ua) = &self.user_agent {
            builder = builder.user_agent(ua.as_str());
            if let Some(major) = chrome_major_from_ua(ua) {
                builder = builder.core_version(major);
            }
        }
        if let Some(platform) = &self.platform {
            builder = builder.platform(platform.as_str());
        }
        if !self.languages.is_empty() {
            if let Some(accept_lang) = Locale::accept_language_list(&self.languages) {
                builder = builder
                    .languages(accept_lang.as_str())
                    .accept_languages(accept_lang);
            } else {
                builder = builder.languages(self.languages.join(","));
            }
            if let Some(first) = self
                .languages
                .first()
                .and_then(|lang| lang.split(';').next())
                .map(str::trim)
                .filter(|lang| !lang.is_empty())
            {
                builder = builder.locale(first);
            }
        }
        if let Some(hw) = self.hardware_concurrency {
            builder = builder.hardware_concurrency(hw);
        }
        if let Some(mem) = self.device_memory {
            builder = builder.device_memory(mem);
        }
        if let (Some(width), Some(height)) = (self.screen_width, self.screen_height) {
            builder = builder.screen(width, height);
        }
        if let (Some(aw), Some(ah)) = (self.avail_width, self.avail_height) {
            builder = builder.avail_screen((aw, ah));
        }
        if let Some(dpr) = self.device_pixel_ratio {
            builder = builder.pixel_ratio(dpr);
        }
        if let Some(cd) = self.color_depth {
            builder = builder.color_depth(cd);
        }
        if let Some(tz) = &self.timezone {
            builder = builder.timezone(tz.as_str());
        }
        if let Some(gl) = self.to_webgl() {
            builder = builder.webgl(gl);
        }

        self.apply_spoof_overrides(builder).build()
    }

    fn to_webgl(&self) -> Option<WebGl> {
        let mut webgl = match (&self.webgl_vendor, &self.webgl_renderer) {
            (Some(vendor), Some(renderer)) => Some(WebGl::new(vendor.as_str(), renderer.as_str())),
            (None, Some(renderer)) => Some(WebGl::renderer_only(renderer.as_str())),
            (Some(vendor), None) => Some(WebGl::vendor_only(vendor.as_str())),
            (None, None) => None,
        };
        if let Some(ref mut gl) = webgl
            && !self.webgl_extensions.is_empty()
        {
            gl.extensions.clone_from(&self.webgl_extensions);
        }
        webgl
    }

    fn apply_spoof_overrides(&self, mut builder: FingerprintBuilder) -> FingerprintBuilder {
        if !self.fonts.is_empty() {
            builder = builder.fonts(self.fonts.clone());
        }
        if let Some(gpc) = self.global_privacy_control {
            builder = builder.global_privacy_control(gpc);
        }
        if let Some(dnt) = &self.do_not_track {
            builder = builder.do_not_track(dnt.as_str());
        }
        if let Some(gb) = self.storage_quota_gb {
            builder = builder.storage_quota(gb.saturating_mul(GIBIBYTE_BYTES));
        }
        if !self.speech_voices.is_empty() {
            builder = builder.speech_voices(self.speech_voices.clone());
        }
        if let Some(rate) = self.audio_sample_rate {
            builder = builder.audio_sample_rate(rate);
        }
        if let Some(canvas) = self.canvas_noise {
            builder = builder.canvas_noise(canvas);
        }
        if let Some(audio) = self.audio_noise {
            builder = builder.audio_noise(audio);
        }
        if let Some(webrtc) = self.webrtc_policy {
            builder = builder.webrtc_policy(webrtc);
        }
        if self.color_gamut.is_some()
            || self.hdr.is_some()
            || self.color_scheme.is_some()
            || self.reduced_motion.is_some()
        {
            let mut mf = MediaFeatures::for_os(self.os.unwrap_or(OsType::Windows));
            if let Some(gamut) = self.color_gamut {
                mf.color_gamut = gamut;
            }
            if self.hdr == Some(true) {
                mf.dynamic_range = DynamicRange::High;
            }
            if let Some(scheme) = self.color_scheme {
                mf.color_scheme = scheme;
            }
            if let Some(motion) = self.reduced_motion {
                mf.reduced_motion = matches!(motion, ReducedMotion::Reduce);
            }
            builder = builder.media_features(mf);
        }
        let non_chromium =
            self.browser.is_some_and(|b| !b.is_chromium()) || self.os == Some(OsType::Ios);
        if self.client_hints_disabled {
            builder = builder.client_hints(Spoof::Off);
        } else if let Some(ch) = &self.client_hints {
            builder = builder.client_hints(ch.to_core());
        } else if non_chromium {
            builder = builder.client_hints(Spoof::Off);
        }
        if let Some(battery) = &self.battery {
            builder = builder.battery(BatteryProfile {
                charging: battery.charging,
                level: battery.level,
                charging_time: battery.charging_time,
                discharging_time: battery.discharging_time,
            });
        } else if non_chromium {
            builder = builder.battery(Spoof::Off);
        }
        if let Some(network) = &self.network {
            builder = builder.connection(ConnectionProfile {
                effective_type: network.effective_type.clone(),
                rtt: network.rtt,
                downlink: network.downlink,
                save_data: network.save_data,
            });
        } else if non_chromium {
            builder = builder.connection(Spoof::Off);
        }
        builder
    }

    /// Creates a [`ProfileFingerprint`] extracted from a built [`Fingerprint`].
    #[must_use]
    fn resolved_languages(fp: &Fingerprint) -> Vec<String> {
        let mut languages = fp
            .languages()
            .value()
            .or_else(|| fp.accept_languages().value())
            .map_or_else(Vec::new, |raw| parse_languages_list(raw));
        if languages.is_empty()
            && let Some(locale) = fp.locale().value()
        {
            languages.push(locale.clone());
        }
        languages
    }

    fn battery_metadata_for(fp: &Fingerprint) -> Option<BatteryMetadata> {
        if fp.battery().is_off() || !fp.browser_type().is_chromium() || fp.os_type() == OsType::Ios
        {
            None
        } else if let Some(battery) = fp.battery().value() {
            Some(BatteryMetadata {
                charging: battery.charging,
                charging_time: battery.charging_time,
                discharging_time: battery.discharging_time,
                level: battery.level,
            })
        } else {
            Some(BatteryMetadata::default())
        }
    }

    fn network_metadata_for(fp: &Fingerprint) -> Option<NetworkMetadata> {
        if fp.connection().is_off()
            || !fp.browser_type().is_chromium()
            || fp.os_type() == OsType::Ios
        {
            None
        } else if let Some(conn) = fp.connection().value() {
            Some(NetworkMetadata {
                downlink: conn.downlink,
                effective_type: conn.effective_type.clone(),
                rtt: conn.rtt,
                save_data: conn.save_data,
            })
        } else {
            Some(NetworkMetadata::default())
        }
    }

    pub fn from_fingerprint(fp: &Fingerprint) -> Self {
        let resolved = fp.resolved_mimics_cow();
        let fp = resolved.as_ref();
        let os = fp.os_type();
        let (width, height) = fp
            .screen()
            .value()
            .map_or_else(|| os.default_screen(), |s| (s.width, s.height));
        let (avail_width, avail_height) = fp.avail_screen().value().map_or_else(
            || {
                let lost = if os.is_mobile() { 0 } else { TASKBAR_HEIGHT };
                (width, height.saturating_sub(lost))
            },
            |a| (a.width, a.height),
        );
        let webgl = fp.webgl().value();
        let media_features = fp.media_features().value();

        Self {
            os: Some(os),
            browser: Some(fp.browser_type()),
            browser_brand: Some(fp.browser_brand()),
            oscpu: fp.oscpu().value().map(ToString::to_string),
            build_id: fp.build_id().value().map(ToString::to_string),
            vendor: fp.vendor().value().map(ToString::to_string),
            product_sub: fp.product_sub().value().map(ToString::to_string),
            user_agent: fp.user_agent().value().map(ToString::to_string),
            platform: fp.platform().value().map(ToString::to_string),
            languages: Self::resolved_languages(fp),
            hardware_concurrency: fp.hardware_concurrency().value().copied(),
            device_memory: fp.device_memory().value().copied(),
            webgl_vendor: webgl.and_then(|w| w.vendor.clone()),
            webgl_renderer: webgl.and_then(|w| w.renderer.clone()),
            webgl_extensions: webgl.map_or_else(Vec::new, |w| w.extensions.clone()),
            canvas_noise: Some(fp.policy().canvas_noise),
            audio_noise: Some(fp.policy().audio_noise),
            webrtc_policy: fp.policy().webrtc_policy,
            color_gamut: media_features.map(|m| m.color_gamut),
            hdr: media_features
                .map(|m| matches!(m.dynamic_range, DynamicRange::High))
                .or(Some(false)),
            audio_sample_rate: fp.audio_sample_rate().or(Some(
                if matches!(os, OsType::Linux | OsType::Android) {
                    LINUX_ANDROID_AUDIO_SAMPLE_RATE_HZ
                } else {
                    DESKTOP_AUDIO_SAMPLE_RATE_HZ
                },
            )),
            fonts: fp.fonts().value().cloned().unwrap_or_default(),
            screen_width: Some(width),
            screen_height: Some(height),
            avail_width: Some(avail_width),
            avail_height: Some(avail_height),
            device_pixel_ratio: fp.pixel_ratio().value().copied(),
            color_depth: fp.color_depth().value().copied(),
            screen_orientation: Some(ScreenOrientation {
                orientation_type: if height > width || os.is_mobile() {
                    ScreenOrientationType::PortraitPrimary
                } else {
                    ScreenOrientationType::LandscapePrimary
                },
                angle: 0,
            }),
            timezone: fp.timezone().value().map(ToString::to_string),
            client_hints: extract_client_hints(fp),
            client_hints_disabled: fp.client_hints().is_off(),
            battery: Self::battery_metadata_for(fp),
            network: Self::network_metadata_for(fp),
            seed: Some(fp.seed()),
            canvas_noise_amplitude: None,
            audio_noise_amplitude: None,
            dom_rect_jitter: None,
            font_metrics_jitter: None,
            webgpu_enabled: true,
            max_touch_points: fp.max_touch_points().value().copied(),
            do_not_track: fp.do_not_track().value().cloned(),
            global_privacy_control: fp.global_privacy_control().value().copied(),
            pdf_viewer_enabled: Some(!os.is_mobile()),
            color_scheme: media_features.map(|m| m.color_scheme),
            reduced_motion: media_features.map(|m| {
                if m.reduced_motion {
                    ReducedMotion::Reduce
                } else {
                    ReducedMotion::NoPreference
                }
            }),
            speech_voices: if fp.speech_voices().is_off() {
                Vec::new()
            } else if let Some(voices) = fp.speech_voices().value() {
                voices.clone()
            } else {
                SpeechVoice::defaults_for(os)
            },
            performance_jitter_ms: None,
            worker_spoofing: true,
            canvas_seed: None,
            audio_seed: None,
            storage_quota_gb: fp
                .storage_quota()
                .value()
                .map(|bytes| (*bytes / GIBIBYTE_BYTES).max(1)),
            outer_chrome_height: None,
            history_min_length: None,
        }
    }

    /// Serializes this profile to formatted JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserializes a profile from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if parsing fails.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}
