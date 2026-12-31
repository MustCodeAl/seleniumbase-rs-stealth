use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::super::profile::{AudioDynamicsCompressor, HdrMode};
use super::super::settings::MOBILE_TOUCH_POINTS;
use super::super::{
    BrowserBrand, BrowserType, ColorGamut, ColorScheme, FingerprintError, Geolocation, OsType,
    ReducedMotion, SpeechVoice, WebGlParameters, WebRtcPolicy,
};

const BATTERY_FULL_THRESHOLD: f64 = 0.999;
const BATTERY_CHARGING_ESTIMATE_SECS: f64 = 1800.0;
const BATTERY_FULL_DISCHARGE_SECS: f64 = 18_000.0;
const BATTERY_MIN_DISCHARGE_SECS: f64 = 600.0;

/// Screen dimension and display constraints for [`FingerprintOptions`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ScreenConstraints {
    /// Minimum screen width in CSS pixels.
    pub min_width: Option<u32>,
    /// Maximum screen width in CSS pixels.
    pub max_width: Option<u32>,
    /// Device pixel ratio override.
    pub device_pixel_ratio: Option<f64>,
    /// High dynamic range mode override.
    pub hdr_mode: Option<HdrMode>,
    /// Color depth in bits per pixel.
    pub color_depth: Option<u32>,
}

impl ScreenConstraints {
    /// Creates empty screen constraints.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            min_width: None,
            max_width: None,
            device_pixel_ratio: None,
            hdr_mode: None,
            color_depth: None,
        }
    }

    /// Sets the minimum screen width in CSS pixels.
    #[must_use]
    pub const fn min_width(mut self, width: u32) -> Self {
        self.min_width = Some(width);
        self
    }

    /// Sets the maximum screen width in CSS pixels.
    #[must_use]
    pub const fn max_width(mut self, width: u32) -> Self {
        self.max_width = Some(width);
        self
    }

    /// Sets the device pixel ratio override.
    #[must_use]
    pub const fn device_pixel_ratio(mut self, dpr: f64) -> Self {
        self.device_pixel_ratio = Some(dpr);
        self
    }

    /// Sets the HDR mode override.
    #[must_use]
    pub const fn hdr_mode(mut self, mode: HdrMode) -> Self {
        self.hdr_mode = Some(mode);
        self
    }

    /// Sets the color depth in bits per pixel.
    #[must_use]
    pub const fn color_depth(mut self, depth: u32) -> Self {
        self.color_depth = Some(depth);
        self
    }
}

/// Network connection override for [`FingerprintOptions`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionOverride {
    /// Effective connection type (`"4g"`, `"3g"`, `"2g"`, `"slow-2g"`).
    pub effective_type: String,
    /// Round-trip time in milliseconds.
    pub rtt_ms: u32,
    /// Downlink bandwidth in Mbps.
    pub downlink_mbps: f64,
    /// Whether `saveData` is enabled.
    pub save_data: bool,
}

impl ConnectionOverride {
    /// Creates a new connection override.
    #[must_use]
    pub fn new(effective_type: impl Into<String>, rtt_ms: u32, downlink_mbps: f64) -> Self {
        Self {
            effective_type: effective_type.into(),
            rtt_ms,
            downlink_mbps,
            save_data: false,
        }
    }

    /// Sets the `saveData` flag.
    #[must_use]
    pub const fn save_data(mut self, enabled: bool) -> Self {
        self.save_data = enabled;
        self
    }
}

/// Explicit `navigator.getBattery()` override for [`FingerprintOptions`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatteryOverride {
    /// Whether the battery is currently charging.
    pub charging: bool,
    /// Battery charge level in `0.0..=1.0`.
    pub level: f64,
    /// Seconds until fully charged (`0.0` when full, `f64::INFINITY` when discharging).
    pub charging_time: f64,
    /// Seconds until discharged (`f64::INFINITY` when charging).
    pub discharging_time: f64,
}

impl BatteryOverride {
    /// Creates a battery override with coherent charging/discharging times.
    #[must_use]
    pub fn new(charging: bool, level: f64) -> Self {
        let clamped = level.clamp(0.0, 1.0);
        Self {
            charging,
            level: clamped,
            charging_time: if charging {
                if clamped >= BATTERY_FULL_THRESHOLD {
                    0.0
                } else {
                    BATTERY_CHARGING_ESTIMATE_SECS
                }
            } else {
                f64::INFINITY
            },
            discharging_time: if charging {
                f64::INFINITY
            } else {
                (clamped * BATTERY_FULL_DISCHARGE_SECS).max(BATTERY_MIN_DISCHARGE_SECS)
            },
        }
    }
}

/// Rich configuration options for [`super::FingerprintGenerator::generate_with`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FingerprintOptions {
    /// Operating system persona.
    pub os: Option<OsType>,
    /// Browser family persona.
    pub browser: Option<BrowserType>,
    /// Specific browser brand within the engine family.
    pub browser_brand: Option<BrowserBrand>,
    /// Explicit User-Agent string override.
    pub user_agent: Option<String>,
    /// Explicit `navigator.platform` override.
    pub platform: Option<String>,
    /// Explicit screen `(width, height)` shorthand override.
    pub window_size: Option<(u32, u32)>,
    /// Additional HTTP headers merged into [`super::GeneratedFingerprint::headers`].
    pub custom_headers: BTreeMap<String, String>,
    /// Minimum Chromium major version.
    pub min_version: Option<u32>,
    /// Maximum Chromium major version.
    pub max_version: Option<u32>,
    /// Ordered `navigator.languages` list.
    pub locales: Option<Vec<String>>,
    /// IANA timezone identifier.
    pub timezone: Option<String>,
    /// Geolocation coordinates.
    pub geolocation: Option<Geolocation>,
    /// Screen geometry and display constraints.
    pub screen: Option<ScreenConstraints>,
    /// Explicit `(vendor, renderer)` WebGL strings.
    pub webgl_override: Option<(String, String)>,
    /// Explicit WebGL 1/2 `getParameter()` limits override.
    pub webgl_params: Option<WebGlParameters>,
    /// Explicit WebGL supported extension list override.
    pub webgl_extensions: Option<Vec<String>>,
    /// Independent deterministic seed for canvas noise.
    pub canvas_seed: Option<u64>,
    /// Independent deterministic seed for Web Audio noise.
    pub audio_seed: Option<u64>,
    /// Configurable `StorageManager.estimate().quota` in GiB.
    pub storage_quota_gb: Option<u64>,
    /// Configurable browser toolbar chrome height in CSS pixels.
    pub outer_chrome_height: Option<u32>,
    /// Configurable minimum `window.history.length` on fresh tabs.
    pub history_min_length: Option<u32>,
    /// Whether WebGPU spoofing is enabled.
    pub webgpu_enabled: bool,
    /// `navigator.hardwareConcurrency` override.
    pub hardware_concurrency: Option<u32>,
    /// `navigator.deviceMemory` override in GiB.
    pub device_memory: Option<u32>,
    /// `navigator.maxTouchPoints` override.
    pub max_touch_points: Option<u32>,
    /// `navigator.doNotTrack` override (`"1"`, `"0"`, `"unspecified"`).
    pub do_not_track: Option<String>,
    /// `navigator.pdfViewerEnabled` override.
    pub pdf_viewer_enabled: Option<bool>,
    /// Canvas noise amplitude override.
    pub canvas_noise_amplitude: Option<f64>,
    /// Audio noise amplitude override.
    pub audio_noise_amplitude: Option<f64>,
    /// Web Audio `AudioContext.sampleRate` override.
    pub audio_sample_rate: Option<u32>,
    /// Web Audio `DynamicsCompressorNode` parameter override.
    pub audio_compressor: Option<AudioDynamicsCompressor>,
    /// `DOMRect` jitter amplitude override.
    pub dom_rect_jitter: Option<f64>,
    /// Font metrics jitter amplitude override.
    pub font_metrics_jitter: Option<f64>,
    /// Explicit installed font list override.
    pub fonts: Option<Vec<String>>,
    /// Explicit `navigator.getBattery()` override.
    pub battery: Option<BatteryOverride>,
    /// Explicit `window.speechSynthesis.getVoices()` override.
    pub speech_voices: Option<Vec<SpeechVoice>>,
    /// CSS `prefers-color-scheme` override.
    pub color_scheme: Option<ColorScheme>,
    /// CSS `prefers-reduced-motion` override.
    pub reduced_motion: Option<ReducedMotion>,
    /// CSS `color-gamut` override.
    pub color_gamut: Option<ColorGamut>,
    /// CSS `dynamic-range` HDR mode override.
    pub hdr_mode: Option<HdrMode>,
    /// Deterministic sub-millisecond `performance.now()` jitter amplitude.
    pub performance_jitter_ms: Option<f64>,
    /// Whether `Worker` / `SharedWorker` navigator consistency spoofing is enabled.
    pub worker_spoofing: bool,
    /// WebRTC IP handling policy.
    pub webrtc_policy: Option<WebRtcPolicy>,
    /// `NetworkInformation` connection override.
    pub connection: Option<ConnectionOverride>,
    /// Synthetic media device counts `(cameras, microphones, speakers)`.
    pub media_devices: Option<(u32, u32, u32)>,
    /// Deterministic seed.
    pub seed: Option<u64>,
}

impl Default for FingerprintOptions {
    fn default() -> Self {
        Self {
            os: None,
            browser: None,
            browser_brand: None,
            user_agent: None,
            platform: None,
            window_size: None,
            custom_headers: BTreeMap::new(),
            min_version: None,
            max_version: None,
            locales: None,
            timezone: None,
            geolocation: None,
            screen: None,
            webgl_override: None,
            webgl_params: None,
            webgl_extensions: None,
            canvas_seed: None,
            audio_seed: None,
            storage_quota_gb: None,
            outer_chrome_height: None,
            history_min_length: None,
            webgpu_enabled: true,
            hardware_concurrency: None,
            device_memory: None,
            max_touch_points: None,
            do_not_track: None,
            pdf_viewer_enabled: None,
            canvas_noise_amplitude: None,
            audio_noise_amplitude: None,
            audio_sample_rate: None,
            audio_compressor: None,
            dom_rect_jitter: None,
            font_metrics_jitter: None,
            fonts: None,
            battery: None,
            speech_voices: None,
            color_scheme: None,
            reduced_motion: None,
            color_gamut: None,
            hdr_mode: None,
            performance_jitter_ms: None,
            worker_spoofing: true,
            webrtc_policy: None,
            connection: None,
            media_devices: None,
            seed: None,
        }
    }
}

impl FingerprintOptions {
    /// Starts a [`FingerprintOptionsBuilder`].
    pub fn builder() -> FingerprintOptionsBuilder {
        FingerprintOptionsBuilder::new()
    }

    /// Preset for a standard Windows desktop Chrome persona.
    #[must_use]
    pub fn windows_chrome() -> Self {
        Self {
            os: Some(OsType::Windows),
            browser: Some(BrowserType::Chromium),
            color_gamut: Some(ColorGamut::Srgb),
            ..Self::default()
        }
    }

    /// Preset for a standard macOS desktop Chrome persona with P3 display.
    #[must_use]
    pub fn macos_chrome() -> Self {
        Self {
            os: Some(OsType::Macos),
            browser: Some(BrowserType::Chromium),
            color_gamut: Some(ColorGamut::P3),
            hdr_mode: Some(HdrMode::High),
            ..Self::default()
        }
    }

    /// Preset for a standard Linux desktop Chrome persona.
    #[must_use]
    pub fn linux_chrome() -> Self {
        Self {
            os: Some(OsType::Linux),
            browser: Some(BrowserType::Chromium),
            color_gamut: Some(ColorGamut::Srgb),
            ..Self::default()
        }
    }

    /// Preset for a mobile Android Chrome persona.
    #[must_use]
    pub fn android_chrome() -> Self {
        Self {
            os: Some(OsType::Android),
            browser: Some(BrowserType::Chromium),
            max_touch_points: Some(MOBILE_TOUCH_POINTS),
            outer_chrome_height: Some(0),
            ..Self::default()
        }
    }

    /// Preset for a mobile iOS Safari persona.
    #[must_use]
    pub fn ios_safari() -> Self {
        Self {
            os: Some(OsType::Ios),
            browser: Some(BrowserType::MobileSafari),
            max_touch_points: Some(MOBILE_TOUCH_POINTS),
            color_gamut: Some(ColorGamut::P3),
            outer_chrome_height: Some(0),
            ..Self::default()
        }
    }
}

/// Accumulates persona overrides before validating and constructing [`FingerprintOptions`].
#[derive(Clone, Debug, Default)]
#[must_use = "FingerprintOptionsBuilder does nothing until build() is called"]
pub struct FingerprintOptionsBuilder {
    inner: FingerprintOptions,
}

impl FingerprintOptionsBuilder {
    /// Creates a new builder with default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the operating system persona.
    pub fn os(mut self, os: OsType) -> Self {
        self.inner.os = Some(os);
        self
    }

    /// Sets the browser family persona.
    pub fn browser(mut self, browser: BrowserType) -> Self {
        self.inner.browser = Some(browser);
        self
    }

    /// Sets the browser brand persona (e.g. `Chrome`, `Edge`, `Brave`, `Opera`, `Vivaldi`; also
    /// accepts [`seleniumbase_rs::browser::config::Browser`]).
    pub fn browser_brand(mut self, brand: impl Into<BrowserBrand>) -> Self {
        self.inner.browser_brand = Some(brand.into());
        self
    }

    /// Sets an explicit `User-Agent` string override.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.inner.user_agent = Some(ua.into());
        self
    }

    /// Sets an explicit `navigator.platform` override.
    pub fn platform(mut self, platform: impl Into<String>) -> Self {
        self.inner.platform = Some(platform.into());
        self
    }

    /// Sets an explicit screen `(width, height)` shorthand override.
    pub fn window_size(mut self, width: u32, height: u32) -> Self {
        self.inner.window_size = Some((width, height));
        self
    }

    /// Adds a custom HTTP header merged into [`super::GeneratedFingerprint::headers`].
    pub fn custom_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.inner.custom_headers.insert(name.into(), value.into());
        self
    }

    /// Sets the minimum Chromium major version.
    pub fn min_version(mut self, version: u32) -> Self {
        self.inner.min_version = Some(version);
        self
    }

    /// Sets the maximum Chromium major version.
    pub fn max_version(mut self, version: u32) -> Self {
        self.inner.max_version = Some(version);
        self
    }

    /// Sets the ordered `navigator.languages` list.
    pub fn locales(mut self, locales: Vec<String>) -> Self {
        self.inner.locales = Some(locales);
        self
    }

    /// Sets the IANA timezone identifier.
    pub fn timezone(mut self, timezone: impl Into<String>) -> Self {
        self.inner.timezone = Some(timezone.into());
        self
    }

    /// Sets the geolocation coordinates.
    pub fn geolocation(mut self, geolocation: Geolocation) -> Self {
        self.inner.geolocation = Some(geolocation);
        self
    }

    /// Sets the screen geometry and display constraints.
    pub fn screen(mut self, screen: ScreenConstraints) -> Self {
        self.inner.screen = Some(screen);
        self
    }

    /// Sets explicit WebGL `(vendor, renderer)` strings.
    pub fn webgl_override(
        mut self,
        vendor: impl Into<String>,
        renderer: impl Into<String>,
    ) -> Self {
        self.inner.webgl_override = Some((vendor.into(), renderer.into()));
        self
    }

    /// Enables or disables WebGPU spoofing.
    pub fn webgpu_enabled(mut self, enabled: bool) -> Self {
        self.inner.webgpu_enabled = enabled;
        self
    }

    /// Sets `navigator.hardwareConcurrency`.
    pub fn hardware_concurrency(mut self, cores: u32) -> Self {
        self.inner.hardware_concurrency = Some(cores);
        self
    }

    /// Sets `navigator.deviceMemory` in GiB.
    pub fn device_memory(mut self, memory_gb: u32) -> Self {
        self.inner.device_memory = Some(memory_gb);
        self
    }

    /// Overrides the per-pixel RGB canvas jitter magnitude (typical range `0.001..=0.05`).
    pub fn canvas_noise_amplitude(mut self, amplitude: f64) -> Self {
        self.inner.canvas_noise_amplitude = Some(amplitude);
        self
    }

    /// Overrides the Web Audio gain-offset noise magnitude (typical range `0.0001..=0.01`).
    pub fn audio_noise_amplitude(mut self, amplitude: f64) -> Self {
        self.inner.audio_noise_amplitude = Some(amplitude);
        self
    }

    /// Sets the Web Audio sample rate in Hz.
    pub fn audio_sample_rate(mut self, rate: u32) -> Self {
        self.inner.audio_sample_rate = Some(rate);
        self
    }

    /// Sets the `DOMRect` jitter amplitude.
    pub fn dom_rect_jitter(mut self, jitter: f64) -> Self {
        self.inner.dom_rect_jitter = Some(jitter);
        self
    }

    /// Sets the font metrics jitter amplitude.
    pub fn font_metrics_jitter(mut self, jitter: f64) -> Self {
        self.inner.font_metrics_jitter = Some(jitter);
        self
    }

    /// Sets the WebRTC IP handling policy.
    pub fn webrtc_policy(mut self, policy: WebRtcPolicy) -> Self {
        self.inner.webrtc_policy = Some(policy);
        self
    }

    /// Sets the `NetworkInformation` connection override.
    pub fn connection(mut self, connection: ConnectionOverride) -> Self {
        self.inner.connection = Some(connection);
        self
    }

    /// Sets synthetic media device counts `(cameras, microphones, speakers)`.
    pub fn media_devices(mut self, cameras: u32, microphones: u32, speakers: u32) -> Self {
        self.inner.media_devices = Some((cameras, microphones, speakers));
        self
    }

    /// Sets the deterministic generation seed.
    pub fn seed(mut self, seed: u64) -> Self {
        self.inner.seed = Some(seed);
        self
    }

    /// Sets explicit installed font names.
    pub fn fonts(mut self, fonts: Vec<String>) -> Self {
        self.inner.fonts = Some(fonts);
        self
    }

    /// Sets explicit `navigator.getBattery()` parameters.
    pub fn battery(mut self, battery: BatteryOverride) -> Self {
        self.inner.battery = Some(battery);
        self
    }

    /// Sets explicit `window.speechSynthesis.getVoices()` entries.
    pub fn speech_voices(mut self, voices: Vec<SpeechVoice>) -> Self {
        self.inner.speech_voices = Some(voices);
        self
    }

    /// Sets `navigator.maxTouchPoints`.
    pub fn max_touch_points(mut self, points: u32) -> Self {
        self.inner.max_touch_points = Some(points);
        self
    }

    /// Sets `navigator.doNotTrack` (`"1"`, `"0"`, or `"unspecified"`).
    pub fn do_not_track(mut self, value: impl Into<String>) -> Self {
        self.inner.do_not_track = Some(value.into());
        self
    }

    /// Sets `navigator.pdfViewerEnabled`.
    pub fn pdf_viewer_enabled(mut self, enabled: bool) -> Self {
        self.inner.pdf_viewer_enabled = Some(enabled);
        self
    }

    /// Sets CSS `prefers-color-scheme`.
    pub fn color_scheme(mut self, scheme: ColorScheme) -> Self {
        self.inner.color_scheme = Some(scheme);
        self
    }

    /// Sets CSS `prefers-reduced-motion`.
    pub fn reduced_motion(mut self, motion: ReducedMotion) -> Self {
        self.inner.reduced_motion = Some(motion);
        self
    }

    /// Sets CSS `color-gamut`.
    pub fn color_gamut(mut self, gamut: ColorGamut) -> Self {
        self.inner.color_gamut = Some(gamut);
        self
    }

    /// Sets CSS `dynamic-range` HDR mode.
    pub fn hdr_mode(mut self, hdr: HdrMode) -> Self {
        self.inner.hdr_mode = Some(hdr);
        self
    }

    /// Sets deterministic sub-millisecond `performance.now()` jitter amplitude in ms.
    pub fn performance_jitter_ms(mut self, jitter_ms: f64) -> Self {
        self.inner.performance_jitter_ms = Some(jitter_ms);
        self
    }

    /// Enables or disables `Worker` / `SharedWorker` navigator consistency spoofing.
    pub fn worker_spoofing(mut self, enabled: bool) -> Self {
        self.inner.worker_spoofing = enabled;
        self
    }

    /// Sets explicit WebGL 1/2 parameter limits.
    pub fn webgl_params(mut self, params: WebGlParameters) -> Self {
        self.inner.webgl_params = Some(params);
        self
    }

    /// Sets explicit Web Audio `DynamicsCompressorNode` parameters.
    pub fn audio_compressor(mut self, compressor: AudioDynamicsCompressor) -> Self {
        self.inner.audio_compressor = Some(compressor);
        self
    }

    /// Sets explicit WebGL supported extension names.
    pub fn webgl_extensions(mut self, extensions: Vec<String>) -> Self {
        self.inner.webgl_extensions = Some(extensions);
        self
    }

    /// Sets an independent deterministic seed for canvas noise.
    pub fn canvas_seed(mut self, seed: u64) -> Self {
        self.inner.canvas_seed = Some(seed);
        self
    }

    /// Sets an independent deterministic seed for Web Audio noise.
    pub fn audio_seed(mut self, seed: u64) -> Self {
        self.inner.audio_seed = Some(seed);
        self
    }

    /// Sets `StorageManager.estimate().quota` in GiB.
    pub fn storage_quota_gb(mut self, gb: u64) -> Self {
        self.inner.storage_quota_gb = Some(gb);
        self
    }

    /// Sets the browser toolbar chrome height offset in CSS pixels.
    pub fn outer_chrome_height(mut self, px: u32) -> Self {
        self.inner.outer_chrome_height = Some(px);
        self
    }

    /// Sets the minimum `window.history.length` reported on fresh tabs.
    pub fn history_min_length(mut self, min_len: u32) -> Self {
        self.inner.history_min_length = Some(min_len);
        self
    }

    /// Validates constraints and builds [`FingerprintOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError`] if `min_version > max_version`, `screen.min_width > screen.max_width`,
    /// `battery.level` is outside `0.0..=1.0`, or `performance_jitter_ms` is negative/non-finite.
    pub fn build(self) -> Result<FingerprintOptions, FingerprintError> {
        if let (Some(min_v), Some(max_v)) = (self.inner.min_version, self.inner.max_version)
            && min_v > max_v
        {
            return Err(FingerprintError::Incoherent {
                setting: "min_version",
                reason: "min_version cannot exceed max_version".to_owned(),
            });
        }
        if let Some(screen) = self.inner.screen
            && let (Some(min_w), Some(max_w)) = (screen.min_width, screen.max_width)
            && min_w > max_w
        {
            return Err(FingerprintError::Incoherent {
                setting: "screen",
                reason: "screen min_width cannot exceed max_width".to_owned(),
            });
        }
        if let Some(bat) = self.inner.battery
            && (!bat.level.is_finite() || !(0.0..=1.0).contains(&bat.level))
        {
            return Err(FingerprintError::Incoherent {
                setting: "battery",
                reason: "battery level must be finite and within 0.0..=1.0".to_owned(),
            });
        }
        if let Some(jitter) = self.inner.performance_jitter_ms
            && (!jitter.is_finite() || jitter < 0.0)
        {
            return Err(FingerprintError::Incoherent {
                setting: "performance_jitter_ms",
                reason: "performance_jitter_ms must be finite and non-negative".to_owned(),
            });
        }
        Ok(self.inner)
    }
}
