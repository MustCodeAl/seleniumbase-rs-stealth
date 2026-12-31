//! Seeded fingerprint generator with correlated display, GPU, WebGPU, audio,
//! Client Hints, media device, battery, network, and font profiles.

mod metadata;
mod options;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use super::model::VersionPinState;
use super::profile::{
    AudioMetadata, BatteryMetadata, ClientHintsHighEntropy, DisplayMetadata, GpuMetadata, HdrMode,
    MediaDeviceInfo, MediaDeviceMetadata, NetworkMetadata, ProfileFingerprint, WebGpuMetadata,
};
use super::randomize::PRESET_CHROMIUM_MAJOR;
use super::settings::DynamicRange;
use super::{
    AudioNoise, BatteryProfile, BrowserBrand, BrowserType, CanvasNoise, ColorGamut,
    ConnectionProfile, Fingerprint, MediaFeatures, OsType, ReducedMotion, Spoof, WebGl,
    WebRtcPolicy,
};
pub(crate) use metadata::DESKTOP_TASKBAR_HEIGHT;
#[cfg(feature = "client")]
pub(crate) use metadata::default_fonts_for_os;
pub use options::{
    BatteryOverride, ConnectionOverride, FingerprintOptions, FingerprintOptionsBuilder,
    ScreenConstraints,
};

const DEFAULT_GENERATOR_SEED: u64 = 0x5EED_C0DE_0000_0001;
const FALLBACK_SCREEN_WIDTH: u32 = 1920;
const FALLBACK_SCREEN_HEIGHT: u32 = 1080;
const MIN_SCALED_SCREEN_HEIGHT: u64 = 200;
const GIBIBYTE_BYTES: u64 = 1024 * 1024 * 1024;

struct CoreParams<'a> {
    seed: u64,
    os: OsType,
    browser: BrowserType,
    brand: Option<BrowserBrand>,
    major: u32,
    major_pinned: bool,
    color_gamut: Option<ColorGamut>,
    hdr: Option<bool>,
    audio_sample_rate: Option<u32>,
    fonts: Option<&'a [String]>,
    canvas_noise: CanvasNoise,
    audio_noise: AudioNoise,
    webrtc_policy: WebRtcPolicy,
}

fn resolve_major_for_options(seed: u64, options: &FingerprintOptions) -> u32 {
    let min_v = options.min_version.unwrap_or(PRESET_CHROMIUM_MAJOR);
    let max_v = options
        .max_version
        .unwrap_or(min_v.max(PRESET_CHROMIUM_MAJOR));
    if min_v <= max_v {
        let span = u64::from(max_v - min_v) + 1;
        min_v + u32::try_from(seed % span).unwrap_or(0)
    } else {
        min_v
    }
}

impl Fingerprint {
    fn synthesize_core(params: &CoreParams<'_>) -> Self {
        let effective_brand = params.brand.or_else(|| {
            (params.browser != BrowserType::Chromium).then(|| params.browser.default_brand())
        });
        let base_fp = match effective_brand {
            Some(BrowserBrand::Safari)
                if params.browser == BrowserType::MobileSafari || params.os == OsType::Ios =>
            {
                Self::randomized_with_major(OsType::Ios, params.seed, params.major)
            }
            Some(brand) => {
                Self::randomized_for_brand_with_major(brand, params.os, params.seed, params.major)
            }
            None => Self::randomized_with_major(params.os, params.seed, params.major),
        }
        .with_version_pin(if params.major_pinned {
            VersionPinState::Pinned
        } else {
            VersionPinState::Unpinned
        });
        let base_mf = base_fp
            .media_features()
            .value()
            .copied()
            .unwrap_or_else(|| MediaFeatures::for_os(params.os));
        let gamut = params.color_gamut.unwrap_or(base_mf.color_gamut);
        let hdr_enabled = params
            .hdr
            .unwrap_or(matches!(params.os, OsType::Macos | OsType::Ios));
        let mut updated_mf = base_mf;
        updated_mf.color_gamut = gamut;
        updated_mf.dynamic_range = if hdr_enabled {
            DynamicRange::High
        } else {
            DynamicRange::Standard
        };

        let mut builder = base_fp
            .to_builder()
            .canvas_noise(params.canvas_noise)
            .audio_noise(params.audio_noise)
            .webrtc_policy(params.webrtc_policy)
            .media_features(updated_mf);

        if base_fp.avail_screen().is_natural()
            && let Some(screen) = base_fp.screen().value()
        {
            let lost = if params.os.is_mobile() {
                0
            } else {
                DESKTOP_TASKBAR_HEIGHT
            };
            builder = builder.avail_screen((screen.width, screen.height.saturating_sub(lost)));
        }
        if let Some(rate) = params.audio_sample_rate {
            builder = builder.audio_sample_rate(rate);
        }
        if let Some(fonts) = params.fonts {
            builder = builder.fonts(fonts.to_vec());
        }
        builder.build().unwrap_or_else(|error| {
            tracing::warn!(%error, "could not finalize generated fingerprint");
            base_fp
        })
    }

    fn apply_options(&self, os: OsType, options: &FingerprintOptions) -> Self {
        let mut builder = self.to_builder();
        if let Some(browser) = options.browser {
            builder = builder.browser_type(browser);
        }
        if let Some(brand) = options.browser_brand {
            builder = builder.browser_brand(brand);
        }
        let effective_browser = options.browser.unwrap_or_else(|| self.browser_type());
        if !effective_browser.is_chromium() || os == OsType::Ios {
            builder = builder
                .client_hints(Spoof::Off)
                .battery(Spoof::Off)
                .connection(Spoof::Off);
        }
        if let Some(ua) = &options.user_agent {
            builder = builder.user_agent(ua.as_str());
        }
        if let Some(platform) = &options.platform {
            builder = builder.platform(platform.as_str());
        }
        if let Some((width, height)) = options.window_size {
            builder = builder.screen(width, height);
            let lost = if os.is_mobile() {
                0
            } else {
                DESKTOP_TASKBAR_HEIGHT
            };
            builder = builder.avail_screen((width, height.saturating_sub(lost)));
        }
        if let Some(locales) = &options.locales
            && !locales.is_empty()
        {
            builder = builder.languages(locales.join(",").as_str());
        }
        if let Some(tz) = &options.timezone {
            builder = builder.timezone(tz.as_str());
        }
        if let Some(geo) = options.geolocation {
            builder = builder.geolocation(geo);
        }
        if let Some(cores) = options.hardware_concurrency {
            builder = builder.hardware_concurrency(cores);
        }
        if let Some(mem) = options.device_memory
            && effective_browser.is_chromium()
            && os != OsType::Ios
        {
            builder = builder.device_memory(f64::from(mem));
        }
        if let Some((vendor, renderer)) = &options.webgl_override {
            builder = builder.webgl(WebGl::new(vendor.as_str(), renderer.as_str()));
        }
        if let Some(screen) = options.screen {
            if let Some(dpr) = screen.device_pixel_ratio {
                builder = builder.pixel_ratio(dpr);
            }
            if let Some(depth) = screen.color_depth {
                builder = builder.color_depth(depth);
            }
            if screen.min_width.is_some() || screen.max_width.is_some() {
                let current_w = self
                    .screen()
                    .value()
                    .map_or(FALLBACK_SCREEN_WIDTH, |s| s.width);
                let current_h = self
                    .screen()
                    .value()
                    .map_or(FALLBACK_SCREEN_HEIGHT, |s| s.height);
                let clamped_w = current_w.clamp(
                    screen.min_width.unwrap_or(0),
                    screen.max_width.unwrap_or(u32::MAX),
                );
                if clamped_w != current_w {
                    let scaled_h = (u64::from(current_h) * u64::from(clamped_w)
                        / u64::from(current_w.max(1)))
                    .max(MIN_SCALED_SCREEN_HEIGHT);
                    let height = u32::try_from(scaled_h).unwrap_or(current_h);
                    builder = builder.screen(clamped_w, height);
                    let lost = if os.is_mobile() {
                        0
                    } else {
                        DESKTOP_TASKBAR_HEIGHT
                    };
                    builder = builder.avail_screen((clamped_w, height.saturating_sub(lost)));
                }
            }
        }
        if let Some(conn) = &options.connection
            && effective_browser.is_chromium()
            && os != OsType::Ios
        {
            builder = builder.connection(ConnectionProfile {
                effective_type: conn.effective_type.clone(),
                rtt: conn.rtt_ms,
                downlink: conn.downlink_mbps,
                save_data: conn.save_data,
            });
        }
        if let Some(battery) = options.battery
            && effective_browser.is_chromium()
            && os != OsType::Ios
        {
            builder = builder.battery(BatteryProfile {
                charging: battery.charging,
                level: battery.level,
                charging_time: battery.charging_time,
                discharging_time: battery.discharging_time,
            });
        }
        if let Some(voices) = &options.speech_voices {
            builder = builder.speech_voices(voices.clone());
        }
        if let Some(points) = options.max_touch_points {
            builder = builder.max_touch_points(points);
        }
        if let Some(dnt) = &options.do_not_track {
            builder = builder.do_not_track(dnt.as_str());
        }
        if let Some(gb) = options.storage_quota_gb {
            builder = builder.storage_quota(gb.saturating_mul(GIBIBYTE_BYTES));
        }
        if options.color_scheme.is_some() || options.reduced_motion.is_some() {
            let mut mf = self
                .media_features()
                .value()
                .copied()
                .unwrap_or_else(|| MediaFeatures::for_os(os));
            if let Some(scheme) = options.color_scheme {
                mf.color_scheme = scheme;
            }
            if let Some(motion) = options.reduced_motion {
                mf.reduced_motion = matches!(motion, ReducedMotion::Reduce);
            }
            builder = builder.media_features(mf);
        }
        builder.build().unwrap_or_else(|error| {
            tracing::warn!(%error, "could not apply network overrides to fingerprint");
            self.clone()
        })
    }

    /// Generates a coherent [`Fingerprint`] from structured [`FingerprintOptions`].
    #[must_use]
    pub fn generate(options: &FingerprintOptions) -> Self {
        let seed = options.seed.unwrap_or(DEFAULT_GENERATOR_SEED);
        let os = options.os.unwrap_or(OsType::Windows);
        let hdr = options
            .hdr_mode
            .or_else(|| options.screen.and_then(|s| s.hdr_mode))
            .map(|mode| mode == HdrMode::High);
        let params = CoreParams {
            seed,
            os,
            browser: options.browser.unwrap_or(BrowserType::Chromium),
            brand: options.browser_brand,
            major: resolve_major_for_options(seed, options),
            major_pinned: options.min_version.is_some() || options.max_version.is_some(),
            color_gamut: options.color_gamut,
            hdr,
            audio_sample_rate: options.audio_sample_rate,
            fonts: options.fonts.as_deref(),
            canvas_noise: CanvasNoise::Persistent,
            audio_noise: AudioNoise::Persistent,
            webrtc_policy: options
                .webrtc_policy
                .unwrap_or(WebRtcPolicy::DisableNonProxiedUdp),
        };
        Self::synthesize_core(&params).apply_options(os, options)
    }
}

/// Advanced Fingerprint Generator with empirical distributions.
#[derive(Clone, Debug)]
pub struct FingerprintGenerator {
    seed: u64,
    os: OsType,
    browser: BrowserType,
    brand: Option<BrowserBrand>,
    major: u32,
    major_pinned: bool,
    color_gamut: Option<ColorGamut>,
    hdr: Option<bool>,
    audio_sample_rate: Option<u32>,
    fonts: Option<Vec<String>>,
    canvas_noise: CanvasNoise,
    audio_noise: AudioNoise,
    webrtc_policy: WebRtcPolicy,
}

impl FingerprintGenerator {
    /// Generates a coherent [`GeneratedFingerprint`] from rich [`FingerprintOptions`].
    #[must_use]
    fn configure_generator(seed: u64, os: OsType, options: &FingerprintOptions) -> Self {
        let major = resolve_major_for_options(seed, options);

        let mut generator = Self::new(seed).os(os);
        if let Some(browser) = options.browser {
            generator = generator.browser(browser);
        }
        if let Some(brand) = options.browser_brand {
            generator = generator.brand(brand);
        }
        if options.min_version.is_some() || options.max_version.is_some() {
            generator = generator.major(major);
        } else {
            generator.major = major;
        }
        if let Some(rate) = options.audio_sample_rate {
            generator = generator.audio_sample_rate(rate);
        }
        if let Some(policy) = options.webrtc_policy {
            generator = generator.webrtc_policy(policy);
        }
        if let Some(fonts) = &options.fonts {
            generator = generator.fonts(fonts.clone());
        }
        if let Some(gamut) = options.color_gamut {
            generator = generator.color_gamut(gamut);
        }
        if let Some(hdr) = options
            .hdr_mode
            .or_else(|| options.screen.and_then(|s| s.hdr_mode))
        {
            generator = generator.hdr(hdr == HdrMode::High);
        }
        generator
    }

    fn build_media_devices_for(
        seed: u64,
        os: OsType,
        options: &FingerprintOptions,
    ) -> MediaDeviceMetadata {
        let Some((cams, mics, spks)) = options.media_devices else {
            return MediaDeviceMetadata::synthetic(seed, os);
        };
        let mut devices = Vec::with_capacity((cams + mics + spks) as usize);
        let mut push_kind = |kind: &str, count: u32, prefix: &str| {
            for i in 0..count {
                devices.push(MediaDeviceInfo {
                    device_id: format!("{seed:016x}-{prefix}-{i}"),
                    kind: kind.to_owned(),
                    label: format!("{prefix} {}", i + 1),
                    group_id: format!("{seed:016x}-grp-{prefix}"),
                });
            }
        };
        push_kind("videoinput", cams, "Camera");
        push_kind("audioinput", mics, "Microphone");
        push_kind("audiooutput", spks, "Speaker");
        MediaDeviceMetadata { devices }
    }

    fn apply_profile_options(
        profile: &mut ProfileFingerprint,
        options: &FingerprintOptions,
        gpu_extensions: &[String],
        fonts: &[String],
        battery: BatteryMetadata,
    ) {
        profile.webgl_extensions = gpu_extensions.to_vec();
        profile.fonts = fonts.to_vec();
        let supports_battery =
            profile.browser.is_none_or(BrowserType::is_chromium) && profile.os != Some(OsType::Ios);
        if supports_battery {
            profile.battery = Some(battery);
        }
        profile.canvas_noise_amplitude = options.canvas_noise_amplitude;
        profile.audio_noise_amplitude = options.audio_noise_amplitude;
        profile.dom_rect_jitter = options.dom_rect_jitter;
        profile.font_metrics_jitter = options.font_metrics_jitter;
        profile.webgpu_enabled = options.webgpu_enabled;
        if let Some(points) = options.max_touch_points {
            profile.max_touch_points = Some(points);
        }
        if let Some(dnt) = &options.do_not_track {
            profile.do_not_track = Some(dnt.clone());
        }
        if let Some(pdf) = options.pdf_viewer_enabled {
            profile.pdf_viewer_enabled = Some(pdf);
        }
        if let Some(scheme) = options.color_scheme {
            profile.color_scheme = Some(scheme);
        }
        if let Some(motion) = options.reduced_motion {
            profile.reduced_motion = Some(motion);
        }
        if let Some(gamut) = options.color_gamut {
            profile.color_gamut = Some(gamut);
        }
        if let Some(hdr) = options.hdr_mode {
            profile.hdr = Some(hdr == HdrMode::High);
        }
        if let Some(voices) = &options.speech_voices {
            profile.speech_voices.clone_from(voices);
        }
        profile.performance_jitter_ms = options.performance_jitter_ms;
        profile.worker_spoofing = options.worker_spoofing;
        profile.canvas_seed = options.canvas_seed;
        profile.audio_seed = options.audio_seed;
        profile.storage_quota_gb = options.storage_quota_gb;
        profile.outer_chrome_height = options.outer_chrome_height;
        profile.history_min_length = options.history_min_length;
    }

    pub fn generate_with(options: &FingerprintOptions) -> GeneratedFingerprint {
        let seed = options.seed.unwrap_or(DEFAULT_GENERATOR_SEED);
        let os = options.os.unwrap_or(OsType::Windows);
        let generator = Self::configure_generator(seed, os, options);

        let base_fp = generator
            .build_core_fingerprint()
            .apply_options(os, options);

        let (gpu_vendor, gpu_renderer, mut gpu_extensions, mut webgl_params) =
            metadata::build_gpu(&base_fp);
        if let Some(ref exts) = options.webgl_extensions {
            gpu_extensions.clone_from(exts);
        }
        if let Some(ref params_override) = options.webgl_params {
            webgl_params = params_override.clone();
        }
        let webgpu = WebGpuMetadata::for_gpu(os, &gpu_vendor, &gpu_renderer);
        let display = metadata::build_display(&base_fp);
        let mut audio = metadata::build_audio(generator.audio_sample_rate, &base_fp);
        if let Some(comp) = options.audio_compressor {
            audio.compressor = comp;
        }
        let media_devices = Self::build_media_devices_for(seed, os, options);
        let battery = if let Some(bat) = options.battery {
            BatteryMetadata {
                charging: bat.charging,
                charging_time: bat.charging_time,
                discharging_time: bat.discharging_time,
                level: bat.level,
            }
        } else {
            metadata::build_battery(&base_fp)
        };
        let network = metadata::build_network(&base_fp);
        let fonts = options
            .fonts
            .clone()
            .unwrap_or_else(|| metadata::build_fonts(generator.fonts.as_deref(), &base_fp));

        let mut profile = ProfileFingerprint::from_fingerprint(&base_fp);
        Self::apply_profile_options(&mut profile, options, &gpu_extensions, &fonts, battery);

        let user_agent = profile.user_agent.clone().unwrap_or_default();
        let client_hints = profile
            .client_hints
            .clone()
            .unwrap_or_else(|| ClientHintsHighEntropy::for_safari(os));
        let mut headers = metadata::generate_headers(
            &base_fp,
            &user_agent,
            profile.client_hints.as_ref(),
            &profile.languages,
        );
        for (name, value) in &options.custom_headers {
            headers.insert(name.clone(), value.clone());
        }

        GeneratedFingerprint {
            profile,
            fingerprint: base_fp,
            headers,
            client_hints,
            audio,
            gpu: GpuMetadata {
                vendor: gpu_vendor,
                renderer: gpu_renderer,
                extensions: gpu_extensions,
                parameters: webgl_params,
            },
            webgpu,
            display,
            media_devices,
            battery,
            network,
            fonts,
        }
    }

    /// Creates a new generator seeded by `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            os: OsType::Windows,
            browser: BrowserType::Chromium,
            brand: None,
            major: PRESET_CHROMIUM_MAJOR,
            major_pinned: false,
            color_gamut: None,
            hdr: None,
            audio_sample_rate: None,
            fonts: None,
            canvas_noise: CanvasNoise::Persistent,
            audio_noise: AudioNoise::Persistent,
            webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
        }
    }

    /// Sets the operating system persona.
    #[must_use]
    pub const fn os(mut self, os: OsType) -> Self {
        self.os = os;
        self
    }

    /// Sets the browser persona.
    #[must_use]
    pub const fn browser(mut self, browser: BrowserType) -> Self {
        self.browser = browser;
        self
    }

    /// Sets the specific browser brand within an engine family (also accepts
    /// [`seleniumbase_rs::browser::config::Browser`]).
    #[must_use]
    pub fn brand(mut self, brand: impl Into<BrowserBrand>) -> Self {
        self.brand = Some(brand.into());
        self
    }

    /// Sets the Chromium major version to claim.
    #[must_use]
    pub const fn major(mut self, major: u32) -> Self {
        self.major = major;
        self.major_pinned = true;
        self
    }

    /// Sets display color gamut (`srgb`, `p3`, `rec2020`).
    #[must_use]
    pub const fn color_gamut(mut self, gamut: ColorGamut) -> Self {
        self.color_gamut = Some(gamut);
        self
    }

    /// Sets High Dynamic Range capability.
    #[must_use]
    pub const fn hdr(mut self, hdr: bool) -> Self {
        self.hdr = Some(hdr);
        self
    }

    /// Sets audio sample rate in Hz.
    #[must_use]
    pub const fn audio_sample_rate(mut self, rate: u32) -> Self {
        self.audio_sample_rate = Some(rate);
        self
    }

    /// Overrides the font enumeration list.
    #[must_use]
    pub fn fonts(mut self, fonts: Vec<String>) -> Self {
        self.fonts = Some(fonts);
        self
    }

    /// Sets canvas noise spoofing mode.
    #[must_use]
    pub const fn canvas_noise(mut self, noise: CanvasNoise) -> Self {
        self.canvas_noise = noise;
        self
    }

    /// Sets audio context noise spoofing mode.
    #[must_use]
    pub const fn audio_noise(mut self, noise: AudioNoise) -> Self {
        self.audio_noise = noise;
        self
    }

    /// Sets WebRTC IP handling policy.
    #[must_use]
    pub const fn webrtc_policy(mut self, policy: WebRtcPolicy) -> Self {
        self.webrtc_policy = policy;
        self
    }

    /// Generates a coherent [`GeneratedFingerprint`] bundle with full parameters.
    #[must_use]
    pub fn generate(&self) -> GeneratedFingerprint {
        let fingerprint = self.build_core_fingerprint();
        let os = fingerprint.os_type();

        let (gpu_vendor, gpu_renderer, gpu_extensions, webgl_params) =
            metadata::build_gpu(&fingerprint);
        let webgpu = WebGpuMetadata::for_gpu(os, &gpu_vendor, &gpu_renderer);
        let display = metadata::build_display(&fingerprint);
        let audio = metadata::build_audio(self.audio_sample_rate, &fingerprint);
        let media_devices = MediaDeviceMetadata::synthetic(self.seed, os);
        let battery = metadata::build_battery(&fingerprint);
        let network = metadata::build_network(&fingerprint);
        let fonts = metadata::build_fonts(self.fonts.as_deref(), &fingerprint);

        let mut profile = ProfileFingerprint::from_fingerprint(&fingerprint);
        profile.webgl_extensions.clone_from(&gpu_extensions);
        if profile.fonts.is_empty() {
            profile.fonts.clone_from(&fonts);
        }

        let user_agent = profile.user_agent.clone().unwrap_or_default();
        let client_hints = profile
            .client_hints
            .clone()
            .unwrap_or_else(|| ClientHintsHighEntropy::for_safari(os));
        let headers = metadata::generate_headers(
            &fingerprint,
            &user_agent,
            profile.client_hints.as_ref(),
            &profile.languages,
        );

        GeneratedFingerprint {
            profile,
            fingerprint,
            headers,
            client_hints,
            audio,
            gpu: GpuMetadata {
                vendor: gpu_vendor,
                renderer: gpu_renderer,
                extensions: gpu_extensions,
                parameters: webgl_params,
            },
            webgpu,
            display,
            media_devices,
            battery,
            network,
            fonts,
        }
    }

    fn build_core_fingerprint(&self) -> Fingerprint {
        Fingerprint::synthesize_core(&CoreParams {
            seed: self.seed,
            os: self.os,
            browser: self.browser,
            brand: self.brand,
            major: self.major,
            major_pinned: self.major_pinned,
            color_gamut: self.color_gamut,
            hdr: self.hdr,
            audio_sample_rate: self.audio_sample_rate,
            fonts: self.fonts.as_deref(),
            canvas_noise: self.canvas_noise,
            audio_noise: self.audio_noise,
            webrtc_policy: self.webrtc_policy,
        })
    }
}

/// The complete generated fingerprint bundle.
#[derive(Clone, Debug)]
pub struct GeneratedFingerprint {
    /// Unified profile representation with clean API keyword names.
    pub profile: ProfileFingerprint,
    /// Validated [`Fingerprint`] instance ready for browser injection.
    pub fingerprint: Fingerprint,
    /// Matching HTTP client request headers.
    pub headers: BTreeMap<String, String>,
    pub client_hints: ClientHintsHighEntropy,
    /// Web Audio characteristics.
    pub audio: AudioMetadata,
    /// WebGL and GPU characteristics.
    pub gpu: GpuMetadata,
    /// WebGPU adapter metadata and limits.
    pub webgpu: WebGpuMetadata,
    /// Screen and display characteristics.
    pub display: DisplayMetadata,
    /// Synthetic audio and video media devices.
    pub media_devices: MediaDeviceMetadata,
    pub battery: BatteryMetadata,
    /// Network connection metadata.
    pub network: NetworkMetadata,
    /// Enumerated font list.
    pub fonts: Vec<String>,
}
