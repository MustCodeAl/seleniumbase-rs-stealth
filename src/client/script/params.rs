use std::fmt::Write as _;

use super::guards::{
    fresh_entropy, js_json, js_num, js_str, push_beacon_guard, push_canvas_toblob_guard,
    push_clipboard_guard, push_codec_support, push_console_debug_guard, push_fullscreen_guard,
    push_hardware_apis, push_iframe_srcdoc_guard, push_keyboard_layout,
    push_markers_webdriver_and_stack, push_media_capabilities, push_native_helpers,
    push_visibility_guard, push_webgl_shader_precision, stable_profile_seed,
};
use super::noise::{
    push_canvas_noise, push_dom_rects, push_history_length_guard, push_intl_timezone,
    push_offscreen_canvas_noise, push_performance_jitter, push_pointer_capabilities,
    push_storage_quota, push_svg_noise, push_timezone_offset, push_webrtc_guard,
};
use super::options::StealthScriptOptions;

use crate::identity::fingerprint::generator::{
    AUDIO_RATE_DEFAULT_HZ, AUDIO_RATE_LINUX_ANDROID_HZ, DEFAULT_COLOR_DEPTH,
    DESKTOP_TASKBAR_HEIGHT, MOBILE_TOUCH_POINTS,
};
use crate::identity::fingerprint::randomize::{PRESET_CHROMIUM_MAJOR, gecko_build_id, gecko_oscpu};
use crate::identity::fingerprint::{
    AudioNoise, BrowserBrand, BrowserType, CanvasNoise, Fingerprint, OsType,
};

use crate::identity::fingerprint::profile::DEFAULT_DEVICE_MEMORY_GB;
use crate::identity::fingerprint::{
    AudioMetadata, BatteryMetadata, ClientHintsHighEntropy, ColorScheme, DisplayMetadata,
    GeneratedFingerprint, GpuMetadata, MediaDeviceMetadata, NetworkMetadata, ProfileFingerprint,
    ReducedMotion, WebGlParameters, WebGpuMetadata,
};

const AUDIO_SEED_MASK: u64 = 0x5DEE_CE66;
const DOM_SEED_MASK: u64 = 0xA5A5_5A5A;
const JS_SEED_U32_MASK: u64 = 0xffff_ffff;
const DEFAULT_HW_CONCURRENCY: u32 = 8;
const DEFAULT_PERFORMANCE_JITTER_MS: f64 = 0.05;
const DESKTOP_OUTER_CHROME_HEIGHT: u32 = 88;
const INITIAL_SCRIPT_CAPACITY_BYTES: usize = 20 * 1024;

/// Bundle of JavaScript injection scripts for stealth evasions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthScriptBundle {
    script: String,
    worker_script: String,
}

impl StealthScriptBundle {
    /// Creates a stealth bundle directly from a validated core [`Fingerprint`].
    #[must_use]
    pub fn new(fingerprint: &Fingerprint) -> Self {
        let profile = ProfileFingerprint::from_fingerprint(fingerprint);
        Self::from_profile(&profile)
    }

    /// Renders only the `WorkerGlobalScope`-safe script for a validated core [`Fingerprint`]
    /// without compiling the full page script.
    #[must_use]
    pub fn worker_script_for_fingerprint(fingerprint: &Fingerprint) -> String {
        let profile = ProfileFingerprint::from_fingerprint(fingerprint);
        let params = ScriptParams::from_parts(
            &profile,
            None,
            None,
            None,
            profile.client_hints.as_ref(),
            None,
            None,
            profile.battery.as_ref(),
            profile.network.as_ref(),
        );
        params.render_worker(&StealthScriptOptions::default())
    }

    /// Creates a stealth bundle from a complete [`GeneratedFingerprint`] bundle.
    #[must_use]
    pub fn from_generated(generated: &GeneratedFingerprint) -> Self {
        Self::from_generated_with(generated, &StealthScriptOptions::default())
    }

    /// Creates a stealth bundle from a complete [`GeneratedFingerprint`] with selective
    /// [`StealthScriptOptions`].
    #[must_use]
    pub fn from_generated_with(
        generated: &GeneratedFingerprint,
        options: &StealthScriptOptions,
    ) -> Self {
        let params = ScriptParams::from_parts(
            &generated.profile,
            Some(&generated.gpu),
            Some(&generated.webgpu),
            Some(&generated.display),
            generated.profile.client_hints.as_ref(),
            Some(&generated.audio),
            Some(&generated.media_devices),
            generated.profile.battery.as_ref(),
            generated.profile.network.as_ref(),
        );
        Self {
            script: params.render_with(options),
            worker_script: params.render_worker(options),
        }
    }

    /// Creates a stealth bundle from a [`ProfileFingerprint`].
    #[must_use]
    pub fn from_profile(profile: &ProfileFingerprint) -> Self {
        Self::from_profile_with(profile, &StealthScriptOptions::default())
    }

    /// Creates a stealth bundle from a [`ProfileFingerprint`] with selective
    /// [`StealthScriptOptions`].
    #[must_use]
    pub fn from_profile_with(profile: &ProfileFingerprint, options: &StealthScriptOptions) -> Self {
        let params = ScriptParams::from_parts(
            profile,
            None,
            None,
            None,
            profile.client_hints.as_ref(),
            None,
            None,
            profile.battery.as_ref(),
            profile.network.as_ref(),
        );
        Self {
            script: params.render_with(options),
            worker_script: params.render_worker(options),
        }
    }

    /// Returns the raw JavaScript string for browser injection.
    #[must_use]
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Returns a `WorkerGlobalScope`-safe JavaScript bootstrap string for WebWorkers
    /// and SharedWorkers (no `window` or `document` references).
    #[must_use]
    pub fn worker_script(&self) -> &str {
        &self.worker_script
    }

    /// Consumes the bundle and returns the JavaScript string.
    #[must_use]
    pub fn into_script(self) -> String {
        self.script
    }

    /// Clones and returns the JavaScript string.
    #[must_use]
    pub fn to_script(&self) -> String {
        self.script.clone()
    }
}

struct DisplayResolved {
    screen_w: u32,
    screen_h: u32,
    avail_w: u32,
    avail_h: u32,
    pixel_ratio: f64,
    color_depth: u32,
    orientation_type: String,
    orientation_angle: u32,
}

struct GraphicsResolved {
    unmasked_vendor: String,
    unmasked_renderer: String,
    extensions_json: String,
    webgl_params: WebGlParameters,
    webgpu: WebGpuMetadata,
}

fn resolve_display(
    os: OsType,
    profile: &ProfileFingerprint,
    display: Option<&DisplayMetadata>,
) -> DisplayResolved {
    let (default_w, default_h) = os.default_screen();
    let screen_w = display.map_or_else(|| profile.screen_width.unwrap_or(default_w), |d| d.width);
    let screen_h = display.map_or_else(|| profile.screen_height.unwrap_or(default_h), |d| d.height);
    let avail_w = display.map_or_else(
        || profile.avail_width.unwrap_or(screen_w),
        |d| d.avail_width,
    );
    let avail_h = display.map_or_else(
        || {
            profile.avail_height.unwrap_or_else(|| {
                if os.is_mobile() {
                    screen_h
                } else {
                    screen_h.saturating_sub(DESKTOP_TASKBAR_HEIGHT)
                }
            })
        },
        |d| d.avail_height,
    );
    let pixel_ratio = display.map_or_else(
        || profile.device_pixel_ratio.unwrap_or(1.0),
        |d| d.pixel_ratio,
    );
    let color_depth = display.map_or_else(
        || profile.color_depth.unwrap_or(DEFAULT_COLOR_DEPTH),
        |d| d.color_depth,
    );
    let orientation_type = display
        .map(|d| d.orientation.orientation_type.as_str().to_owned())
        .or_else(|| {
            profile
                .screen_orientation
                .map(|o| o.orientation_type.as_str().to_owned())
        })
        .unwrap_or_else(|| {
            if screen_h > screen_w || os.is_mobile() {
                "portrait-primary".to_owned()
            } else {
                "landscape-primary".to_owned()
            }
        });
    let orientation_angle = display
        .map(|d| d.orientation.angle)
        .or_else(|| profile.screen_orientation.map(|o| o.angle))
        .unwrap_or(0);

    DisplayResolved {
        screen_w,
        screen_h,
        avail_w,
        avail_h,
        pixel_ratio,
        color_depth,
        orientation_type,
        orientation_angle,
    }
}

fn resolve_graphics(
    os: OsType,
    profile: &ProfileFingerprint,
    gpu: Option<&GpuMetadata>,
    webgpu: Option<&WebGpuMetadata>,
) -> GraphicsResolved {
    let unmasked_vendor = gpu
        .map(|g| g.vendor.clone())
        .or_else(|| profile.webgl_vendor.clone())
        .unwrap_or_else(|| match os {
            OsType::Macos => "Google Inc. (Apple)".to_owned(),
            OsType::Ios => "Apple Inc.".to_owned(),
            OsType::Android => "Qualcomm".to_owned(),
            OsType::Linux => "Google Inc. (Intel)".to_owned(),
            _ => "Google Inc. (NVIDIA)".to_owned(),
        });
    let unmasked_renderer =
        gpu.map(|g| g.renderer.clone())
            .or_else(|| profile.webgl_renderer.clone())
            .unwrap_or_else(|| match os {
                OsType::Macos => {
                    "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)".to_owned()
                }
                OsType::Ios => "Apple GPU".to_owned(),
                OsType::Android => "Adreno (TM) 740".to_owned(),
                OsType::Linux => {
                    "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)".to_owned()
                }
                _ => "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
                    .to_owned(),
            });
    let extensions = gpu
        .map(|g| &g.extensions)
        .filter(|e| !e.is_empty())
        .unwrap_or(&profile.webgl_extensions);
    let webgl_params = gpu.map_or_else(
        || WebGlParameters::for_gpu(os, &unmasked_vendor, &unmasked_renderer),
        |g| g.parameters.clone(),
    );
    let webgpu = webgpu
        .cloned()
        .unwrap_or_else(|| WebGpuMetadata::for_gpu(os, &unmasked_vendor, &unmasked_renderer));

    GraphicsResolved {
        unmasked_vendor,
        unmasked_renderer,
        extensions_json: js_json(extensions, "[]"),
        webgl_params,
        webgpu,
    }
}

struct ScriptParams {
    os: OsType,
    browser: BrowserType,
    brand: BrowserBrand,
    oscpu: Option<String>,
    build_id: Option<String>,
    vendor: Option<String>,
    product_sub: Option<String>,
    canvas_seed: u64,
    canvas_density: u32,
    audio_seed: u64,
    audio_noise_enabled: bool,
    dom_seed: u64,
    user_agent: Option<String>,
    languages_json: String,
    primary_lang: String,
    platform: String,
    hw_concurrency: u32,
    device_memory: Option<f64>,
    max_touch_points: u32,
    display: DisplayResolved,
    graphics: GraphicsResolved,
    client_hints: Option<ClientHintsHighEntropy>,
    audio: AudioMetadata,
    media_devices_json: String,
    battery: Option<BatteryMetadata>,
    network: Option<NetworkMetadata>,
    fonts_json: String,
    do_not_track: Option<String>,
    pdf_viewer_enabled: Option<bool>,
    color_scheme: Option<ColorScheme>,
    reduced_motion: Option<ReducedMotion>,
    color_gamut: Option<String>,
    hdr: bool,
    speech_voices_json: String,
    performance_jitter_ms: f64,
    worker_spoofing: bool,
    timezone: Option<String>,
    webrtc_policy: Option<crate::identity::fingerprint::WebRtcPolicy>,
    storage_quota_gb: Option<u64>,
    outer_chrome_height: u32,
    history_min_length: u32,
}

#[cfg(test)]
pub(super) fn resolve_profile_brand(profile: &ProfileFingerprint) -> BrowserBrand {
    ScriptParams::from_parts(
        profile,
        None,
        None,
        None,
        profile.client_hints.as_ref(),
        None,
        None,
        profile.battery.as_ref(),
        profile.network.as_ref(),
    )
    .brand
}

impl ScriptParams {
    fn resolve_seeds(profile: &ProfileFingerprint) -> (u64, u64, u32, u64, bool) {
        let base_seed = profile.seed.unwrap_or_else(|| stable_profile_seed(profile));
        let canvas_mode = profile.canvas_noise.unwrap_or(CanvasNoise::Persistent);
        let canvas_seed = profile.canvas_seed.unwrap_or_else(|| {
            if canvas_mode == CanvasNoise::Random {
                base_seed ^ fresh_entropy()
            } else {
                base_seed
            }
        });
        let canvas_density = match canvas_mode {
            CanvasNoise::Natural => 0,
            CanvasNoise::Low => 8,
            _ => 1,
        };

        let audio_mode = profile.audio_noise.unwrap_or(AudioNoise::Persistent);
        let audio_noise_enabled = audio_mode != AudioNoise::Natural;
        let audio_seed = profile.audio_seed.unwrap_or_else(|| {
            if audio_mode == AudioNoise::Random {
                base_seed ^ AUDIO_SEED_MASK ^ fresh_entropy()
            } else {
                base_seed ^ AUDIO_SEED_MASK
            }
        });
        (
            base_seed,
            canvas_seed,
            canvas_density,
            audio_seed,
            audio_noise_enabled,
        )
    }

    fn resolve_client_hints(
        os: OsType,
        browser: BrowserType,
        brand: BrowserBrand,
        profile: &ProfileFingerprint,
        client_hints: Option<&ClientHintsHighEntropy>,
    ) -> Option<ClientHintsHighEntropy> {
        if profile.client_hints_disabled || !browser.is_chromium() || os == OsType::Ios {
            return None;
        }
        Some(client_hints.cloned().unwrap_or_else(|| {
            let major = profile
                .user_agent
                .as_deref()
                .and_then(|ua| ua.split_once("Chrome/"))
                .and_then(|(_, rest)| rest.split('.').next())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(PRESET_CHROMIUM_MAJOR);
            ClientHintsHighEntropy::for_brand(os, brand, major)
        }))
    }

    fn resolve_audio_metadata(
        os: OsType,
        profile: &ProfileFingerprint,
        audio: Option<&AudioMetadata>,
    ) -> AudioMetadata {
        audio.cloned().unwrap_or_else(|| AudioMetadata {
            sample_rate: profile.audio_sample_rate.unwrap_or(
                if matches!(os, OsType::Linux | OsType::Android) {
                    AUDIO_RATE_LINUX_ANDROID_HZ
                } else {
                    AUDIO_RATE_DEFAULT_HZ
                },
            ),
            ..AudioMetadata::default()
        })
    }

    fn infer_brand(
        browser: BrowserType,
        user_agent: Option<&str>,
        client_hints: Option<&ClientHintsHighEntropy>,
    ) -> BrowserBrand {
        match browser {
            BrowserType::Firefox => BrowserBrand::Firefox,
            BrowserType::Safari | BrowserType::MobileSafari => BrowserBrand::Safari,
            BrowserType::Chromium => {
                if let Some(ua) = user_agent {
                    if ua.contains("Edg/")
                        || ua.contains("EdgA/")
                        || ua.contains("EdgiOS/")
                        || ua.contains("HeadlessEdg/")
                    {
                        return BrowserBrand::Edge;
                    }
                    if ua.contains("OPR/") || ua.contains("OPT/") {
                        return BrowserBrand::Opera;
                    }
                    if ua.contains("Vivaldi/") {
                        return BrowserBrand::Vivaldi;
                    }
                }
                if let Some(hints) = client_hints {
                    for entry in &hints.brands {
                        match entry.brand.as_str() {
                            "Microsoft Edge" => return BrowserBrand::Edge,
                            "Opera" => return BrowserBrand::Opera,
                            "Brave" => return BrowserBrand::Brave,
                            "Vivaldi" => return BrowserBrand::Vivaldi,
                            _ => {}
                        }
                    }
                }
                BrowserBrand::Chrome
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "aggregates optional metadata overrides with profile fallbacks"
    )]
    fn from_parts(
        profile: &ProfileFingerprint,
        gpu: Option<&GpuMetadata>,
        webgpu: Option<&WebGpuMetadata>,
        display: Option<&DisplayMetadata>,
        client_hints: Option<&ClientHintsHighEntropy>,
        audio: Option<&AudioMetadata>,
        media_devices: Option<&MediaDeviceMetadata>,
        battery: Option<&BatteryMetadata>,
        network: Option<&NetworkMetadata>,
    ) -> Self {
        let os = profile.os.unwrap_or(OsType::Windows);
        let browser = profile.browser.unwrap_or(if os == OsType::Ios {
            BrowserType::MobileSafari
        } else {
            BrowserType::Chromium
        });
        let brand = profile.browser_brand.unwrap_or_else(|| {
            Self::infer_brand(browser, profile.user_agent.as_deref(), client_hints)
        });
        let (base_seed, canvas_seed, canvas_density, audio_seed, audio_noise_enabled) =
            Self::resolve_seeds(profile);
        let languages = if profile.languages.is_empty() {
            vec!["en-US".to_owned(), "en".to_owned()]
        } else {
            profile.languages.clone()
        };
        let primary_lang = languages
            .first()
            .cloned()
            .unwrap_or_else(|| "en-US".to_owned());

        Self {
            os,
            browser,
            brand,
            oscpu: profile.oscpu.clone(),
            build_id: profile.build_id.clone(),
            vendor: profile.vendor.clone(),
            product_sub: profile.product_sub.clone(),
            canvas_seed,
            canvas_density,
            audio_seed,
            audio_noise_enabled,
            dom_seed: base_seed ^ DOM_SEED_MASK,
            user_agent: profile.user_agent.clone(),
            languages_json: js_json(&languages, "[\"en-US\",\"en\"]"),
            primary_lang,
            platform: profile
                .platform
                .clone()
                .unwrap_or_else(|| os.platform().to_owned()),
            hw_concurrency: profile
                .hardware_concurrency
                .unwrap_or(DEFAULT_HW_CONCURRENCY),
            device_memory: if !browser.is_chromium() || os == OsType::Ios {
                None
            } else {
                profile.device_memory.or(Some(DEFAULT_DEVICE_MEMORY_GB))
            },
            max_touch_points: profile.max_touch_points.unwrap_or(if os.is_mobile() {
                MOBILE_TOUCH_POINTS
            } else {
                0
            }),
            display: resolve_display(os, profile, display),
            graphics: resolve_graphics(os, profile, gpu, webgpu),
            client_hints: Self::resolve_client_hints(os, browser, brand, profile, client_hints),
            audio: Self::resolve_audio_metadata(os, profile, audio),
            media_devices_json: media_devices
                .map_or_else(|| "[]".to_owned(), |m| js_json(&m.devices, "[]")),
            battery: if !browser.is_chromium() || os == OsType::Ios {
                None
            } else {
                battery.copied()
            },
            network: if !browser.is_chromium() || os == OsType::Ios {
                None
            } else {
                network.cloned()
            },
            fonts_json: js_json(&profile.fonts, "[]"),
            do_not_track: profile.do_not_track.clone(),
            pdf_viewer_enabled: profile.pdf_viewer_enabled.or(Some(!os.is_mobile())),
            color_scheme: profile.color_scheme,
            reduced_motion: profile.reduced_motion,
            color_gamut: profile
                .color_gamut
                .map(|g| format!("{g:?}").to_ascii_lowercase()),
            hdr: profile.hdr.unwrap_or(false),
            speech_voices_json: js_json(&profile.speech_voices, "[]"),
            performance_jitter_ms: profile
                .performance_jitter_ms
                .unwrap_or(DEFAULT_PERFORMANCE_JITTER_MS),
            worker_spoofing: profile.worker_spoofing,
            timezone: profile.timezone.clone(),
            webrtc_policy: profile.webrtc_policy,
            storage_quota_gb: profile.storage_quota_gb,
            outer_chrome_height: profile.outer_chrome_height.unwrap_or(if os.is_mobile() {
                0
            } else {
                DESKTOP_OUTER_CHROME_HEIGHT
            }),
            history_min_length: profile.history_min_length.unwrap_or(2),
        }
    }

    fn push_document_and_graphics(&self, options: &StealthScriptOptions, out: &mut String) {
        if options.navigator_extras {
            self.push_navigator_extras(out);
        }
        if options.plugins_mime {
            self.push_plugins_mime(out);
        }
        if options.client_hints {
            self.push_client_hints(out);
        }
        if options.screen_geometry {
            self.push_screen(out);
        }
        if options.css_media_queries {
            self.push_css_media_queries(out);
        }
        if options.dom_rect_noise {
            push_dom_rects(out, self.dom_seed);
        }
        if options.canvas_noise {
            push_canvas_noise(out, self.canvas_seed, self.canvas_density);
        }
        if options.offscreen_canvas {
            push_offscreen_canvas_noise(out, self.canvas_seed, self.canvas_density);
        }
        if options.fonts {
            self.push_fonts_and_measure_text(out);
        }
        if options.webgl {
            self.push_webgl_parameters(out);
            self.push_webgl_extras(out);
        }
        if options.webgpu {
            self.push_webgpu(out);
        }
        if options.audio_noise {
            self.push_audio_context(out);
            self.push_audio_signal_noise(out);
        }
    }

    fn push_environment_and_guards(&self, options: &StealthScriptOptions, out: &mut String) {
        if options.media_devices || options.battery || options.navigator_extras {
            self.push_devices_battery_network(out);
        }
        if options.speech_voices {
            self.push_speech_voices(out);
        }
        if options.performance_jitter {
            push_performance_jitter(out, self.performance_jitter_ms, self.dom_seed);
        }
        if options.worker_spoofing && self.worker_spoofing {
            self.push_worker_spoofing(out);
        }
        if options.intl_timezone {
            push_intl_timezone(out, self.timezone.as_deref(), &self.primary_lang);
        }
        if options.webrtc_guard {
            push_webrtc_guard(out, self.webrtc_policy);
        }
        if options.svg_noise {
            push_svg_noise(out, self.dom_seed);
        }
        if options.window_geometry {
            self.push_window_geometry(out);
        }
        if options.storage_quota {
            push_storage_quota(out, self.os, self.storage_quota_gb);
        }
        if options.hardware_apis {
            push_hardware_apis(out);
        }
        if options.visibility_guard {
            push_visibility_guard(out);
        }
        if options.console_debug_guard {
            push_console_debug_guard(out);
        }
        if options.mouse_coord_guard {
            self.push_mouse_coord_guard(out);
        }
        if options.codec_support {
            push_codec_support(out);
        }
        if options.timezone_offset {
            push_timezone_offset(out, self.timezone.as_deref());
        }
        if options.iframe_srcdoc_guard {
            push_iframe_srcdoc_guard(out);
        }
        if options.history_length_guard {
            push_history_length_guard(out, self.history_min_length);
        }
        if options.canvas_toblob_guard && !options.canvas_noise {
            push_canvas_toblob_guard(out);
        }
        if options.webgl_shader_precision {
            push_webgl_shader_precision(out);
        }
        if options.media_capabilities {
            push_media_capabilities(out);
        }
        if options.keyboard_layout {
            push_keyboard_layout(out);
        }
        if options.clipboard_guard {
            push_clipboard_guard(out);
        }
        if options.fullscreen_guard {
            push_fullscreen_guard(out);
        }
        if options.pointer_capabilities {
            push_pointer_capabilities(out, self.os);
        }
        if options.beacon_guard {
            push_beacon_guard(out);
        }
        if options.chrome_runtime || options.permissions {
            self.push_chrome_and_permissions(out);
        }
    }

    fn render_worker(&self, options: &StealthScriptOptions) -> String {
        const WORKER_SCRIPT_CAPACITY_BYTES: usize = 8_192;
        let mut out = String::with_capacity(WORKER_SCRIPT_CAPACITY_BYTES);
        out.push_str("(function() {\n  'use strict';\n\n");
        push_native_helpers(&mut out);
        if options.webdriver {
            out.push_str(
                "  try {\n    const navProto = typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator);\n    defineGetter(navProto, 'webdriver', () => false);\n  } catch (_) {}\n\n",
            );
        }
        self.push_navigator(&mut out);
        if options.client_hints {
            self.push_client_hints(&mut out);
        }
        if options.webgl {
            self.push_webgl_parameters(&mut out);
        }
        if options.intl_timezone {
            push_timezone_offset(&mut out, self.timezone.as_deref());
        }
        out.push_str("})();\n");
        out
    }

    fn render_with(&self, options: &StealthScriptOptions) -> String {
        let mut out = String::with_capacity(INITIAL_SCRIPT_CAPACITY_BYTES);
        out.push_str("(function() {\n  'use strict';\n\n");
        push_native_helpers(&mut out);
        if options.webdriver || options.iframe_content_window || options.error_stack_scrub {
            push_markers_webdriver_and_stack(&mut out);
        }
        self.push_navigator(&mut out);
        self.push_document_and_graphics(options, &mut out);
        self.push_environment_and_guards(options, &mut out);
        out.push_str("})();\n");
        out
    }

    fn push_navigator(&self, out: &mut String) {
        let primary_lang = js_str(&self.primary_lang);
        let platform = js_str(&self.platform);
        let _ = writeln!(
            out,
            "  // 2. Navigator properties & Languages (prototype-level)
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    const languages = Object.freeze({languages});
    defineGetter(navProto, 'languages', () => languages);
    defineGetter(navProto, 'language', () => {primary_lang});
    defineGetter(navProto, 'platform', () => {platform});
    defineGetter(navProto, 'hardwareConcurrency', () => {hw});
    defineGetter(navProto, 'maxTouchPoints', () => {touch});",
            languages = self.languages_json,
            hw = self.hw_concurrency,
            touch = self.max_touch_points,
        );
        if let Some(mem) = self.device_memory {
            let mem_js = js_num(mem);
            let _ = writeln!(
                out,
                "    defineGetter(navProto, 'deviceMemory', () => {mem_js});"
            );
        } else if !self.browser.is_chromium() {
            out.push_str("    delete navProto.deviceMemory;\n");
        }
        let vendor = self.vendor.as_deref().or(if self.browser.is_gecko() {
            Some("")
        } else if self.browser.is_webkit() {
            Some("Apple Computer, Inc.")
        } else {
            None
        });
        if let Some(vendor) = vendor {
            let vendor_js = js_str(vendor);
            let _ = writeln!(
                out,
                "    defineGetter(navProto, 'vendor', () => {vendor_js});"
            );
        }
        let product_sub = self.product_sub.as_deref().or(if self.browser.is_gecko() {
            Some("20100101")
        } else if self.browser.is_webkit() {
            Some("20030107")
        } else {
            None
        });
        if let Some(product_sub) = product_sub {
            let sub_js = js_str(product_sub);
            let _ = writeln!(
                out,
                "    defineGetter(navProto, 'productSub', () => {sub_js});"
            );
        }
        let oscpu = self.oscpu.as_deref().or_else(|| {
            self.browser
                .is_gecko()
                .then(|| gecko_oscpu(self.os))
                .flatten()
        });
        if let Some(oscpu) = oscpu {
            let oscpu_js = js_str(oscpu);
            let _ = writeln!(
                out,
                "    defineGetter(navProto, 'oscpu', () => {oscpu_js});"
            );
        }
        let build_id = self
            .build_id
            .as_deref()
            .or_else(|| (self.browser.is_gecko() && self.os != OsType::Ios).then(gecko_build_id));
        if let Some(build_id) = build_id {
            let build_js = js_str(build_id);
            let _ = writeln!(
                out,
                "    defineGetter(navProto, 'buildID', () => {build_js});"
            );
        }
        if self.brand == BrowserBrand::Brave {
            out.push_str(
                "    const braveApi = { isBrave: makeNative(() => Promise.resolve(true), 'isBrave') };\n    defineGetter(navProto, 'brave', () => braveApi);\n",
            );
        }
        if let Some(ua) = &self.user_agent {
            let ua_js = js_str(ua);
            let app_ver = js_str(&ua.replacen("Mozilla/", "", 1));
            let _ = writeln!(
                out,
                "    defineGetter(navProto, 'userAgent', () => {ua_js});\n    defineGetter(navProto, 'appVersion', () => {app_ver});"
            );
        }
        out.push_str("  } catch (_) {}\n\n");
    }

    fn push_client_hints(&self, out: &mut String) {
        let Some(ch) = &self.client_hints else {
            out.push_str(
                "  // 3. Client Hints absent for non-Chromium persona\n  try {\n    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);\n    delete navProto.userAgentData;\n  } catch (_) {}\n\n",
            );
            return;
        };

        let brands_json = js_json(&ch.brands, "[]");
        let full_list_json = js_json(&ch.full_version_list, "[]");
        let form_factors_json = js_json(&ch.form_factors, "[\"Desktop\"]");
        let arch = js_str(&ch.architecture);
        let bitness = js_str(&ch.bitness);
        let model = js_str(&ch.model);
        let platform = js_str(&ch.platform);
        let platform_v = js_str(&ch.platform_version);
        let ua_full = js_str(&ch.ua_full_version);
        let mobile = ch.mobile;
        let wow64 = ch.wow64;

        let _ = writeln!(
            out,
            r"  // 3. Client Hints (navigator.userAgentData)
  try {{
    const brands = Object.freeze({brands_json}.map((b) => Object.freeze({{ brand: b.brand, version: b.version }})));
    const fullVersionList = Object.freeze({full_list_json}.map((b) => Object.freeze({{ brand: b.brand, version: b.version }})));
    const formFactors = Object.freeze({form_factors_json});
    const highEntropy = {{
      architecture: {arch},
      bitness: {bitness},
      model: {model},
      platform: {platform},
      platformVersion: {platform_v},
      uaFullVersion: {ua_full},
      fullVersionList: fullVersionList,
      brands: brands,
      mobile: {mobile},
      wow64: {wow64},
      formFactors: formFactors
    }};
    const uaProto = typeof NavigatorUAData !== 'undefined'
      ? NavigatorUAData.prototype
      : (navigator.userAgentData ? Object.getPrototypeOf(navigator.userAgentData) : null);
    const getHighEntropyImpl = function getHighEntropyValues(hints) {{
      const res = {{ brands: brands, mobile: {mobile}, platform: {platform} }};
      if (Array.isArray(hints)) {{
        for (const key of hints) {{
          if (Object.prototype.hasOwnProperty.call(highEntropy, key)) {{
            res[key] = highEntropy[key];
          }}
        }}
      }}
      return Promise.resolve(res);
    }};
    const toJsonImpl = function toJSON() {{
      return {{ brands: brands, mobile: {mobile}, platform: {platform} }};
    }};
    if (uaProto) {{
      defineGetter(uaProto, 'brands', () => brands);
      defineGetter(uaProto, 'mobile', () => {mobile});
      defineGetter(uaProto, 'platform', () => {platform});
      uaProto.getHighEntropyValues = makeNative(getHighEntropyImpl, 'getHighEntropyValues', uaProto.getHighEntropyValues);
      uaProto.toJSON = makeNative(toJsonImpl, 'toJSON', uaProto.toJSON);
    }}
    if (!navigator.userAgentData && globalThis.isSecureContext) {{
      const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
      const uaData = {{
        brands: brands,
        mobile: {mobile},
        platform: {platform},
        getHighEntropyValues: makeNative(getHighEntropyImpl, 'getHighEntropyValues'),
        toJSON: makeNative(toJsonImpl, 'toJSON')
      }};
      defineGetter(navProto, 'userAgentData', () => uaData);
    }}
  }} catch (_) {{}}
"
        );
    }

    fn push_screen(&self, out: &mut String) {
        let display = &self.display;
        let orientation_type = js_str(&display.orientation_type);
        let _ = writeln!(
            out,
            r"  // 4. Screen geometry (Screen.prototype & ScreenOrientation)
  try {{
    if (typeof Screen !== 'undefined') {{
      defineGetter(Screen.prototype, 'width', () => {w});
      defineGetter(Screen.prototype, 'height', () => {h});
      defineGetter(Screen.prototype, 'availWidth', () => {aw});
      defineGetter(Screen.prototype, 'availHeight', () => {ah});
      defineGetter(Screen.prototype, 'availTop', () => 0);
      defineGetter(Screen.prototype, 'availLeft', () => 0);
      defineGetter(Screen.prototype, 'isExtended', () => false);
      defineGetter(Screen.prototype, 'colorDepth', () => {cd});
      defineGetter(Screen.prototype, 'pixelDepth', () => {cd});
    }}
    const dprDesc = Object.getOwnPropertyDescriptor(window, 'devicePixelRatio');
    Object.defineProperty(window, 'devicePixelRatio', {{
      get: makeNative(() => {dpr}, 'get devicePixelRatio'),
      set: dprDesc ? dprDesc.set : undefined,
      enumerable: dprDesc ? dprDesc.enumerable : true,
      configurable: true
    }});
    if (typeof ScreenOrientation !== 'undefined') {{
      defineGetter(ScreenOrientation.prototype, 'type', () => {orientation_type});
      defineGetter(ScreenOrientation.prototype, 'angle', () => {angle});
    }}
  }} catch (_) {{}}
",
            w = display.screen_w,
            h = display.screen_h,
            aw = display.avail_w,
            ah = display.avail_h,
            cd = display.color_depth,
            dpr = js_num(display.pixel_ratio),
            angle = display.orientation_angle,
        );
    }

    fn push_fonts_and_measure_text(&self, out: &mut String) {
        let _ = writeln!(
            out,
            r"  // 5c. FontFaceSet shield and CanvasRenderingContext2D.measureText jitter
  try {{
    const canvasSeed = ({canvas_seed} >>> 0);
    const canvasDensity = {canvas_density};
    const allowedFonts = new Set({fonts_json});
    const genericFonts = new Set(['serif', 'sans-serif', 'monospace', 'cursive', 'fantasy',
      'system-ui', 'ui-serif', 'ui-sans-serif', 'ui-monospace', 'ui-rounded', 'math', 'emoji', 'fangsong']);
    const fontSizeToken = /^(?:(?:\d+(?:\.\d+)?|\.\d+)(?:px|pt|pc|em|ex|ch|rem|vw|vh|vmin|vmax|cm|mm|in|q|%)|(?:xx-small|x-small|small|medium|large|x-large|xx-large|xxx-large|smaller|larger))(?:\/\S*)?$/i;
    const parseFontFamily = (spec) => {{
      if (typeof spec !== 'string') return '';
      const first = spec.split(',')[0].replace(/['\x22]/g, '').trim();
      const tokens = first.split(/\s+/);
      for (let i = 0; i < tokens.length - 1; i++) {{
        if (fontSizeToken.test(tokens[i])) return tokens.slice(i + 1).join(' ');
      }}
      return first;
    }};
    const fontAllowed = (family) => allowedFonts.size === 0 || allowedFonts.has(family) || genericFonts.has(family.toLowerCase());

    if (allowedFonts.size > 0 && typeof FontFaceSet !== 'undefined') {{
      const origCheck = FontFaceSet.prototype.check;
      FontFaceSet.prototype.check = makeNative(function check(spec) {{
        return fontAllowed(parseFontFamily(spec));
      }}, 'check', origCheck);
    }}

    if (typeof CanvasRenderingContext2D !== 'undefined') {{
      const origMeasureText = CanvasRenderingContext2D.prototype.measureText;
      CanvasRenderingContext2D.prototype.measureText = makeNative(function measureText(text) {{
        const family = parseFontFamily(this.font);
        let metrics;
        if (family && !fontAllowed(family)) {{
          const saved = this.font;
          try {{
            this.font = this.font.replace(family, 'sans-serif');
            metrics = origMeasureText.apply(this, arguments);
          }} finally {{
            this.font = saved;
          }}
        }} else {{
          metrics = origMeasureText.apply(this, arguments);
        }}
        if (canvasDensity <= 0 || !metrics) return metrics;
        const h = hashString(canvasSeed, String(text) + '|' + String(this.font));
        const delta = ((h / 4294967296) - 0.5) * 2e-4;
        const wrapped = typeof TextMetrics !== 'undefined' ? Object.create(TextMetrics.prototype) : {{}};
        const props = ['width', 'actualBoundingBoxLeft', 'actualBoundingBoxRight',
          'actualBoundingBoxAscent', 'actualBoundingBoxDescent',
          'fontBoundingBoxAscent', 'fontBoundingBoxDescent',
          'alphabeticBaseline', 'emHeightAscent', 'emHeightDescent',
          'hangingBaseline', 'ideographicBaseline'];
        for (const prop of props) {{
          if (prop in metrics) {{
            const val = metrics[prop];
            const adjusted = (prop === 'width' || prop === 'actualBoundingBoxLeft' || prop === 'actualBoundingBoxRight')
              ? val + delta
              : val;
            Object.defineProperty(wrapped, prop, {{ value: adjusted, enumerable: true, configurable: true }});
          }}
        }}
        return wrapped;
      }}, 'measureText', origMeasureText);
    }}
  }} catch (_) {{}}
",
            canvas_seed = self.canvas_seed & JS_SEED_U32_MASK,
            canvas_density = self.canvas_density,
            fonts_json = self.fonts_json,
        );
    }

    fn push_webgl_parameters(&self, out: &mut String) {
        let graphics = &self.graphics;
        let webgl = &graphics.webgl_params;
        let unmasked_vendor = js_str(&graphics.unmasked_vendor);
        let unmasked_renderer = js_str(&graphics.unmasked_renderer);
        let (vendor_str, renderer_str, glsl1_str, glsl2_str) = match self.browser {
            BrowserType::Firefox => (
                js_str("Mozilla"),
                js_str("Mozilla"),
                js_str("WebGL GLSL ES 1.0"),
                js_str("WebGL GLSL ES 3.00"),
            ),
            BrowserType::Safari | BrowserType::MobileSafari => (
                js_str(&webgl.vendor),
                js_str(&webgl.renderer),
                js_str("WebGL GLSL ES 1.0"),
                js_str("WebGL GLSL ES 3.00"),
            ),
            BrowserType::Chromium => (
                js_str(&webgl.vendor),
                js_str(&webgl.renderer),
                js_str("WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)"),
                js_str("WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)"),
            ),
        };
        let max_viewport_dims_json = js_json(&webgl.max_viewport_dims, "[16384,16384]");
        let line_width_json = js_json(&webgl.aliased_line_width_range, "[1.0,1.0]");
        let point_size_json = js_json(&webgl.aliased_point_size_range, "[1.0,1024.0]");

        let _ = writeln!(
            out,
            r"  // 6. WebGL 1 & 2 parameter tables
  try {{
    const unmaskedVendor = {unmasked_vendor};
    const unmaskedRenderer = {unmasked_renderer};
    const maxViewportDims = new Int32Array({max_viewport_dims_json});
    const lineWidthRange = new Float32Array({line_width_json});
    const pointSizeRange = new Float32Array({point_size_json});

    const patchWebGLParams = (proto, isWebGL2) => {{
      if (!proto) return;
      const origGetParameter = proto.getParameter;
      proto.getParameter = makeNative(function getParameter(param) {{
        switch (param) {{
          case 37445: return unmaskedVendor;
          case 37446: return unmaskedRenderer;
          case 7936: return {vendor_str};
          case 7937: return {renderer_str};
          case 35724: return isWebGL2 ? {glsl2_str} : {glsl1_str};
          case 3379: return {max_tex};
          case 34076: return {max_cube};
          case 34024: return {max_rb};
          case 3386: return maxViewportDims;
          case 33902: return lineWidthRange;
          case 33901: return pointSizeRange;
          case 34921: return {max_attribs};
          case 36347: return {max_v_uniform};
          case 36348: return {max_varying};
          case 36349: return {max_f_uniform};
          case 35661: return {max_combined_tex};
          case 35660: return {max_v_tex};
          case 34930: return {max_tex_units};
          case 3414: return 24;
          case 3415: return 8;
          case 32883: return {max_3d};
          case 35071: return {max_array_layers};
          case 36063: return {max_color_att};
          case 34852: return {max_draw_buf};
          case 35375: return {max_ubo_bindings};
          case 35376: return {max_ubo_size};
          case 35380: return {ubo_align};
          case 37154: return {max_v_out};
          case 37157: return {max_f_in};
          case 35076: return {min_texel};
          case 35077: return {max_texel};
          case 37155: return {max_tf};
          default: return origGetParameter.apply(this, arguments);
        }}
      }}, 'getParameter', origGetParameter);
    }};

    if (globalThis.WebGLRenderingContext) patchWebGLParams(WebGLRenderingContext.prototype, false);
    if (globalThis.WebGL2RenderingContext) patchWebGLParams(WebGL2RenderingContext.prototype, true);
  }} catch (_) {{}}
",
            max_tex = webgl.max_texture_size,
            max_cube = webgl.max_cube_map_texture_size,
            max_rb = webgl.max_renderbuffer_size,
            max_attribs = webgl.max_vertex_attribs,
            max_v_uniform = webgl.max_vertex_uniform_vectors,
            max_varying = webgl.max_varying_vectors,
            max_f_uniform = webgl.max_fragment_uniform_vectors,
            max_combined_tex = webgl.max_combined_texture_image_units,
            max_v_tex = webgl.max_vertex_texture_image_units,
            max_tex_units = webgl.max_texture_image_units,
            max_3d = webgl.max_3d_texture_size,
            max_array_layers = webgl.max_array_texture_layers,
            max_color_att = webgl.max_color_attachments,
            max_draw_buf = webgl.max_draw_buffers,
            max_ubo_bindings = webgl.max_uniform_buffer_bindings,
            max_ubo_size = webgl.max_uniform_block_size,
            ubo_align = webgl.uniform_buffer_offset_alignment,
            max_v_out = webgl.max_vertex_output_components,
            max_f_in = webgl.max_fragment_input_components,
            min_texel = webgl.min_program_texel_offset,
            max_texel = webgl.max_program_texel_offset,
            max_tf = webgl.max_transform_feedback_separate_components,
        );
    }

    fn push_webgl_extras(&self, out: &mut String) {
        let _ = writeln!(
            out,
            r"  // 6b. WebGL extensions, shader precision, and readPixels LSB jitter
  try {{
    const extensions = {extensions_json};
    const allowedLower = extensions.map((e) => e.toLowerCase());
    const glSeed = ({canvas_seed} >>> 0);
    const glJitterEnabled = {gl_jitter};

    const patchWebGLExtras = (proto) => {{
      if (!proto) return;
      if (extensions.length > 0) {{
        const origSupported = proto.getSupportedExtensions;
        proto.getSupportedExtensions = makeNative(function getSupportedExtensions() {{
          return extensions.slice();
        }}, 'getSupportedExtensions', origSupported);
        const origGetExtension = proto.getExtension;
        proto.getExtension = makeNative(function getExtension(name) {{
          if (allowedLower.indexOf(String(name).toLowerCase()) === -1) return null;
          return origGetExtension.apply(this, arguments);
        }}, 'getExtension', origGetExtension);
      }}

      const origPrecision = proto.getShaderPrecisionFormat;
      if (origPrecision) {{
        proto.getShaderPrecisionFormat = makeNative(function getShaderPrecisionFormat(shaderType, precisionType) {{
          const res = origPrecision.apply(this, arguments);
          if (res && res.precision !== undefined) {{
            return {{ rangeMin: res.rangeMin, rangeMax: res.rangeMax, precision: res.precision }};
          }}
          return {{ rangeMin: 127, rangeMax: 127, precision: 23 }};
        }}, 'getShaderPrecisionFormat', origPrecision);
      }}

      const origReadPixels = proto.readPixels;
      if (glJitterEnabled && origReadPixels) {{
        proto.readPixels = makeNative(function readPixels(x, y, w, h, format, type, pixels) {{
          origReadPixels.apply(this, arguments);
          if (pixels && (pixels instanceof Uint8Array || pixels instanceof Uint8ClampedArray)) {{
            const base = (Math.floor(Number(y)) || 0) * 65536 + (Math.floor(Number(x)) || 0);
            for (let i = 0; i < pixels.length; i += 4) {{
              if (hashWithSeed(glSeed, base + i) % 8 === 0) {{
                pixels[i] ^= 1;
              }}
            }}
          }}
        }}, 'readPixels', origReadPixels);
      }}
    }};

    if (window.WebGLRenderingContext) patchWebGLExtras(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) patchWebGLExtras(WebGL2RenderingContext.prototype);
  }} catch (_) {{}}
",
            extensions_json = self.graphics.extensions_json,
            canvas_seed = self.canvas_seed & JS_SEED_U32_MASK,
            gl_jitter = self.canvas_density > 0,
        );
    }

    fn push_webgpu(&self, out: &mut String) {
        let graphics = &self.graphics;
        let vendor = js_str(&graphics.webgpu.vendor);
        let arch = js_str(&graphics.webgpu.architecture);
        let desc = js_str(&graphics.webgpu.description);
        let features_json = js_json(&graphics.webgpu.features, "[]");
        let limits_json = js_json(&graphics.webgpu.limits, "{}");
        let adapterless = self.os == OsType::Linux && graphics.webgpu.vendor != "intel";

        let _ = writeln!(
            out,
            r"  // 7. WebGPU GPUAdapter.prototype.info, GPUAdapterInfo, and limits
  try {{
    const webgpuLimits = {limits_json};
    const webgpuFeatures = new Set({features_json});
    const adapterless = {adapterless};
    const adapterInfo = {{
      vendor: {vendor},
      architecture: {arch},
      device: '',
      description: {desc}
    }};

    if (typeof GPUAdapterInfo !== 'undefined') {{
      defineGetter(GPUAdapterInfo.prototype, 'vendor', () => adapterInfo.vendor);
      defineGetter(GPUAdapterInfo.prototype, 'architecture', () => adapterInfo.architecture);
      defineGetter(GPUAdapterInfo.prototype, 'device', () => adapterInfo.device);
      defineGetter(GPUAdapterInfo.prototype, 'description', () => adapterInfo.description);
    }}

    if (typeof GPUAdapter !== 'undefined') {{
      defineGetter(GPUAdapter.prototype, 'info', () => adapterInfo);
      if (GPUAdapter.prototype.requestAdapterInfo) {{
        const origReqInfo = GPUAdapter.prototype.requestAdapterInfo;
        GPUAdapter.prototype.requestAdapterInfo = makeNative(function requestAdapterInfo() {{
          return Promise.resolve(adapterInfo);
        }}, 'requestAdapterInfo', origReqInfo);
      }}
    }}

    const gpuProto = typeof GPU !== 'undefined'
      ? GPU.prototype
      : (navigator.gpu ? Object.getPrototypeOf(navigator.gpu) : null);
    if (gpuProto && gpuProto.requestAdapter) {{
      const origRequestAdapter = gpuProto.requestAdapter;
      gpuProto.requestAdapter = makeNative(function requestAdapter() {{
        if (adapterless) return Promise.resolve(null);
        return origRequestAdapter.apply(this, arguments).then((realAdapter) => {{
          if (realAdapter) return realAdapter;
          const mockAdapter = typeof GPUAdapter !== 'undefined' ? Object.create(GPUAdapter.prototype) : {{}};
          Object.defineProperties(mockAdapter, {{
            features: {{ value: webgpuFeatures, enumerable: true, configurable: true }},
            limits: {{ value: webgpuLimits, enumerable: true, configurable: true }},
            isFallbackAdapter: {{ value: false, enumerable: true, configurable: true }},
            info: {{ value: adapterInfo, enumerable: true, configurable: true }},
            requestAdapterInfo: {{
              value: makeNative(() => Promise.resolve(adapterInfo), 'requestAdapterInfo'),
              configurable: true
            }}
          }});
          return mockAdapter;
        }});
      }}, 'requestAdapter', origRequestAdapter);
    }}
  }} catch (_) {{}}
"
        );
    }

    fn push_audio_context(&self, out: &mut String) {
        let audio = &self.audio;
        let _ = writeln!(
            out,
            r"  // 8. Web Audio API context metadata (sampleRate, latency, compressor, maxChannelCount)
  try {{
    const patchAudioContext = (AudioCtx, patchSampleRate) => {{
      if (!AudioCtx || !AudioCtx.prototype) return;
      if (patchSampleRate) {{
        defineGetter(AudioCtx.prototype, 'sampleRate', () => {sample_rate});
      }}
      defineGetter(AudioCtx.prototype, 'baseLatency', () => {base_latency});
      defineGetter(AudioCtx.prototype, 'outputLatency', () => {output_latency});
      const origCreateCompressor = AudioCtx.prototype.createDynamicsCompressor;
      if (origCreateCompressor) {{
        AudioCtx.prototype.createDynamicsCompressor = makeNative(function createDynamicsCompressor() {{
          const node = origCreateCompressor.apply(this, arguments);
          try {{
            node.threshold.value = {comp_thresh};
            node.knee.value = {comp_knee};
            node.ratio.value = {comp_ratio};
            node.attack.value = {comp_attack};
            node.release.value = {comp_release};
          }} catch (_) {{}}
          return node;
        }}, 'createDynamicsCompressor', origCreateCompressor);
      }}
    }};

    if (window.AudioContext) patchAudioContext(AudioContext, true);
    if (window.webkitAudioContext) patchAudioContext(webkitAudioContext, true);
    if (window.OfflineAudioContext) patchAudioContext(OfflineAudioContext, false);
    if (typeof AudioDestinationNode !== 'undefined') {{
      defineGetter(AudioDestinationNode.prototype, 'maxChannelCount', () => {channels});
    }}
  }} catch (_) {{}}
",
            sample_rate = audio.sample_rate,
            base_latency = js_num(audio.base_latency),
            output_latency = js_num(audio.output_latency),
            channels = audio.max_channel_count,
            comp_thresh = js_num(f64::from(audio.compressor.threshold)),
            comp_knee = js_num(f64::from(audio.compressor.knee)),
            comp_ratio = js_num(f64::from(audio.compressor.ratio)),
            comp_attack = js_num(f64::from(audio.compressor.attack)),
            comp_release = js_num(f64::from(audio.compressor.release)),
        );
    }

    fn push_audio_signal_noise(&self, out: &mut String) {
        if !self.audio_noise_enabled {
            return;
        }
        let _ = writeln!(
            out,
            r"  // 8b. Web Audio signal noise (AudioBuffer.getChannelData / copyFromChannel & AnalyserNode)
  try {{
    const audioSeed = ({audio_seed} >>> 0);
    const audioNoise = (index) => hashWithSeed(audioSeed, index) / 4294967296 - 0.5;

    if (window.OfflineAudioContext && OfflineAudioContext.prototype.startRendering) {{
      const origStartRendering = OfflineAudioContext.prototype.startRendering;
      OfflineAudioContext.prototype.startRendering = makeNative(function startRendering() {{
        return origStartRendering.apply(this, arguments).then((buffer) => {{
          if (buffer && buffer.getChannelData) buffer.getChannelData(0);
          return buffer;
        }});
      }}, 'startRendering', origStartRendering);
    }}

    if (window.AudioBuffer) {{
      const perturbedBuffers = new WeakSet();
      const origGetChannelData = AudioBuffer.prototype.getChannelData;
      const origCopyFromChannel = AudioBuffer.prototype.copyFromChannel;
      AudioBuffer.prototype.getChannelData = makeNative(function getChannelData(channel) {{
        const data = origGetChannelData.apply(this, arguments);
        if (!perturbedBuffers.has(data.buffer)) {{
          perturbedBuffers.add(data.buffer);
          const offset = (Number(channel) || 0) * 100003;
          for (let i = 0; i < data.length; i += 100) {{
            data[i] += audioNoise(i + offset) * 1e-7;
          }}
        }}
        return data;
      }}, 'getChannelData', origGetChannelData);

      if (origCopyFromChannel) {{
        AudioBuffer.prototype.copyFromChannel = makeNative(function copyFromChannel(destination, channel) {{
          this.getChannelData(channel);
          return origCopyFromChannel.apply(this, arguments);
        }}, 'copyFromChannel', origCopyFromChannel);
      }}
    }}

    if (window.AnalyserNode) {{
      const origFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
      if (origFloatFreq) {{
        AnalyserNode.prototype.getFloatFrequencyData = makeNative(function getFloatFrequencyData(array) {{
          origFloatFreq.apply(this, arguments);
          for (let i = 0; i < array.length; i++) array[i] += audioNoise(i) * 0.0002;
        }}, 'getFloatFrequencyData', origFloatFreq);
      }}
      const origByteFreq = AnalyserNode.prototype.getByteFrequencyData;
      if (origByteFreq) {{
        AnalyserNode.prototype.getByteFrequencyData = makeNative(function getByteFrequencyData(array) {{
          origByteFreq.apply(this, arguments);
          for (let i = 0; i < array.length; i += 4) {{
            if (array[i] > 0) {{
              const delta = (hashWithSeed(audioSeed, i + 1009) % 3) - 1;
              array[i] = Math.max(0, Math.min(255, array[i] + delta));
            }}
          }}
        }}, 'getByteFrequencyData', origByteFreq);
      }}
      const origFloatTime = AnalyserNode.prototype.getFloatTimeDomainData;
      if (origFloatTime) {{
        AnalyserNode.prototype.getFloatTimeDomainData = makeNative(function getFloatTimeDomainData(array) {{
          origFloatTime.apply(this, arguments);
          for (let i = 0; i < array.length; i += 4) array[i] += audioNoise(i + 3001) * 1e-6;
        }}, 'getFloatTimeDomainData', origFloatTime);
      }}
      const origByteTime = AnalyserNode.prototype.getByteTimeDomainData;
      if (origByteTime) {{
        AnalyserNode.prototype.getByteTimeDomainData = makeNative(function getByteTimeDomainData(array) {{
          origByteTime.apply(this, arguments);
          for (let i = 0; i < array.length; i += 4) {{
            const delta = (hashWithSeed(audioSeed, i + 5003) % 3) - 1;
            array[i] = Math.max(0, Math.min(255, array[i] + delta));
          }}
        }}, 'getByteTimeDomainData', origByteTime);
      }}
    }}
  }} catch (_) {{}}
",
            audio_seed = self.audio_seed & JS_SEED_U32_MASK,
        );
    }

    fn push_devices_battery_network(&self, out: &mut String) {
        let _ = writeln!(
            out,
            r"  // 9. Media Devices (prototype-level)
  try {{
    if (typeof MediaDevices !== 'undefined' && MediaDevices.prototype.enumerateDevices) {{
      const syntheticDevices = {media_devices};
      const origEnum = MediaDevices.prototype.enumerateDevices;
      MediaDevices.prototype.enumerateDevices = makeNative(function enumerateDevices() {{
        return Promise.resolve(syntheticDevices.map((d) => ({{
          deviceId: d.device_id,
          kind: d.kind,
          label: d.label,
          groupId: d.group_id,
          toJSON: function() {{
            return {{
              deviceId: this.deviceId,
              kind: this.kind,
              label: this.label,
              groupId: this.groupId
            }};
          }}
        }})));
      }}, 'enumerateDevices', origEnum);
    }}
  }} catch (_) {{}}
",
            media_devices = self.media_devices_json,
        );

        if let Some(bat) = self.battery {
            let ch_time = js_num(bat.charging_time);
            let dis_time = js_num(bat.discharging_time);
            let level = js_num(bat.level);
            let _ = writeln!(
                out,
                r"  // 10. Battery Status
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    const origBattery = navProto && navProto.getBattery;
    if (origBattery) {{
      const batteryInfo = {{
        charging: {charging},
        chargingTime: {ch_time},
        dischargingTime: {dis_time},
        level: {level},
        addEventListener: () => {{}},
        removeEventListener: () => {{}},
        dispatchEvent: () => false,
        onchargingchange: null,
        onchargingtimechange: null,
        ondischargingtimechange: null,
        onlevelchange: null
      }};
      navProto.getBattery = makeNative(function getBattery() {{
        return Promise.resolve(batteryInfo);
      }}, 'getBattery', origBattery);
    }}
  }} catch (_) {{}}
",
                charging = bat.charging,
            );
        } else {
            out.push_str(
                "  // 10. Battery API removed for persona\n  try { delete Object.getPrototypeOf(navigator).getBattery; } catch (_) {}\n\n",
            );
        }

        if let Some(net) = &self.network {
            let net_type = js_str(&net.effective_type);
            let downlink = js_num(net.downlink);
            let _ = writeln!(
                out,
                r"  // 11. Network Information (NetworkInformation.prototype)
  try {{
    if (typeof NetworkInformation !== 'undefined') {{
      const netProto = NetworkInformation.prototype;
      if ('downlink' in netProto) defineGetter(netProto, 'downlink', () => {downlink});
      if ('effectiveType' in netProto) defineGetter(netProto, 'effectiveType', () => {net_type});
      if ('rtt' in netProto) defineGetter(netProto, 'rtt', () => {rtt});
      if ('saveData' in netProto) defineGetter(netProto, 'saveData', () => {save_data});
    }}
  }} catch (_) {{}}
",
                rtt = net.rtt,
                save_data = net.save_data,
            );
        } else {
            out.push_str(
                "  // 11. Network Information removed for persona\n  try { delete Object.getPrototypeOf(navigator).connection; } catch (_) {}\n\n",
            );
        }
    }

    fn push_chrome_and_permissions(&self, out: &mut String) {
        if self.browser == BrowserType::Chromium {
            out.push_str(
                r"  // 12. Window Chrome & Notification/Permissions alignment
  try {
    if (!window.chrome) {
      const startLoad = Date.now() / 1000;
      window.chrome = {
        app: {
          isInstalled: false,
          InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
          RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
          getDetails: makeNative(() => null, 'getDetails'),
          getIsInstalled: makeNative(() => false, 'getIsInstalled'),
          installState: makeNative(() => Promise.resolve('not_installed'), 'installState'),
          runningState: makeNative(() => 'cannot_run', 'runningState')
        },
        csi: makeNative(() => ({
          startE: Date.now(),
          onloadT: Date.now(),
          pageT: 1000,
          tran: 15
        }), 'csi'),
        loadTimes: makeNative(() => ({
          requestTime: startLoad - 0.5,
          startLoadTime: startLoad - 0.45,
          commitLoadTime: startLoad - 0.4,
          finishDocumentLoadTime: startLoad - 0.2,
          firstPaintTime: startLoad - 0.35,
          finishLoadTime: startLoad - 0.1,
          wasFetchedViaSpdy: true,
          wasNpnNegotiated: true,
          npnNegotiatedProtocol: 'h2',
          wasAlternateProtocolAvailable: false,
          connectionInfo: 'h2'
        }), 'loadTimes'),
        runtime: {
          id: undefined,
          lastError: undefined,
          OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
          OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
          PlatformArch: { ARM: 'arm', ARM64: 'arm64', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
          PlatformNaclArch: { ARM: 'arm', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
          PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
          RequestUpdateCheckStatus: { NO_UPDATE: 'no_update', THROTTLED: 'throttled', UPDATE_AVAILABLE: 'update_available' },
          connect: makeNative(() => ({
            postMessage: () => {},
            disconnect: () => {},
            onDisconnect: { addListener: () => {} },
            onMessage: { addListener: () => {} }
          }), 'connect'),
          sendMessage: makeNative(() => Promise.resolve({}), 'sendMessage'),
          getURL: makeNative((p) => 'chrome-extension://' + (p || ''), 'getURL'),
          getManifest: makeNative(() => ({}), 'getManifest')
        }
      };
    }
  } catch (_) {}
",
            );
        } else {
            out.push_str(
                "  // 12. Non-Chromium window cleanup & Safari object\n  try { delete window.chrome; } catch (_) {}\n",
            );
            if self.browser.is_webkit() {
                out.push_str(
                    "  try {\n    if (typeof window.safari === 'undefined') {\n      Object.defineProperty(window, 'safari', {\n        value: {\n          pushNotification: {\n            permission: makeNative(() => ({ permission: 'default' }), 'permission'),\n            requestPermission: makeNative(() => {}, 'requestPermission')\n          }\n        },\n        configurable: true,\n        enumerable: true,\n        writable: false\n      });\n    }\n  } catch (_) {}\n",
                );
            }
        }

        out.push_str(
            r"
  try {
    const states = { granted: 'granted', denied: 'denied', 'default': 'prompt' };
    if (typeof Notification !== 'undefined' && Notification.permission === 'denied') {
      defineGetter(Notification, 'permission', () => 'default');
    }
    if (typeof Permissions !== 'undefined' && Permissions.prototype.query) {
      const origQuery = Permissions.prototype.query;
      Permissions.prototype.query = makeNative(function query(descriptor) {
        const result = origQuery.apply(this, arguments);
        if (!(descriptor && descriptor.name === 'notifications' && typeof Notification !== 'undefined')) {
          return result;
        }
        return result.then((status) => {
          try {
            Object.defineProperty(status, 'state', {
              value: states[Notification.permission] || status.state,
              enumerable: true,
              configurable: true
            });
          } catch (_) {}
          return status;
        });
      }, 'query', origQuery);
    }
  } catch (_) {}
",
        );
    }

    fn push_navigator_extras(&self, out: &mut String) {
        let dnt = self
            .do_not_track
            .as_deref()
            .map_or_else(|| "null".to_owned(), js_str);
        let pdf = self.pdf_viewer_enabled.unwrap_or(true);
        let _ = writeln!(
            out,
            r"  // 13. Navigator Extras (doNotTrack, pdfViewerEnabled)
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    if ({has_dnt}) defineGetter(navProto, 'doNotTrack', () => {dnt});
    defineGetter(navProto, 'pdfViewerEnabled', () => {pdf});
  }} catch (_) {{}}
",
            has_dnt = self.do_not_track.is_some(),
        );
    }

    fn push_plugins_mime(&self, out: &mut String) {
        if self.os.is_mobile() {
            return;
        }
        let plugins_list = if self.browser == BrowserType::Safari {
            r"[
      { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    ]"
        } else {
            r"[
      { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Microsoft Edge PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    ]"
        };
        let _ = writeln!(
            out,
            r"  // 13b. Navigator Plugins & MimeTypes (desktop PDF viewer entries)
  try {{
    const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
    const pluginDefs = {plugins_list};
    const mimeDefs = [
      {{ type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format' }},
      {{ type: 'text/pdf', suffixes: 'pdf', description: 'Portable Document Format' }},
    ];
    let cachedPlugins = null;
    let cachedMimes = null;
    const buildPlugins = () => {{
      const list = pluginDefs.map((d) => {{
        const p = Object.create(Plugin.prototype);
        Object.defineProperties(p, {{
          name: {{ value: d.name }},
          filename: {{ value: d.filename }},
          description: {{ value: d.description }},
          length: {{ value: mimeDefs.length }},
        }});
        return p;
      }});
      const arr = Object.create(PluginArray.prototype);
      list.forEach((p, i) => {{ arr[i] = p; arr[p.name] = p; }});
      Object.defineProperties(arr, {{
        length: {{ value: list.length }},
        item: {{ value: makeNative(function item(i) {{ return list[i] || null; }}, 'item') }},
        namedItem: {{ value: makeNative(function namedItem(n) {{ return list.find((p) => p.name === n) || null; }}, 'namedItem') }},
        refresh: {{ value: makeNative(function refresh() {{}}, 'refresh') }},
      }});
      return arr;
    }};
    const buildMimes = () => {{
      const first = navigator.plugins[0];
      const list = mimeDefs.map((m) => {{
        const mm = Object.create(MimeType.prototype);
        Object.defineProperties(mm, {{
          type: {{ value: m.type }},
          suffixes: {{ value: m.suffixes }},
          description: {{ value: m.description }},
          enabledPlugin: {{ value: first }},
        }});
        return mm;
      }});
      const arr = Object.create(MimeTypeArray.prototype);
      list.forEach((m, i) => {{ arr[i] = m; arr[m.type] = m; }});
      Object.defineProperties(arr, {{
        length: {{ value: list.length }},
        item: {{ value: makeNative(function item(i) {{ return list[i] || null; }}, 'item') }},
        namedItem: {{ value: makeNative(function namedItem(n) {{ return list.find((m) => m.type === n) || null; }}, 'namedItem') }},
      }});
      return arr;
    }};
    defineGetter(navProto, 'plugins', () => cachedPlugins || (cachedPlugins = buildPlugins()));
    defineGetter(navProto, 'mimeTypes', () => cachedMimes || (cachedMimes = buildMimes()));
  }} catch (_) {{}}
"
        );
    }

    fn push_speech_voices(&self, out: &mut String) {
        let _ = writeln!(
            out,
            r"  // 14. SpeechSynthesis Voices
  try {{
    const syntheticVoices = {voices};
    if (syntheticVoices.length && typeof window.speechSynthesis !== 'undefined') {{
      const synthProto = Object.getPrototypeOf(window.speechSynthesis);
      const origGetVoices = synthProto && synthProto.getVoices;
      if (origGetVoices) {{
        const voiceObjects = syntheticVoices.map((v) => Object.freeze({{
          name: v.name,
          lang: v.lang,
          voiceURI: v.voice_uri,
          localService: !!v.local_service,
          default: !!v.default
        }}));
        synthProto.getVoices = makeNative(function getVoices() {{
          return voiceObjects.slice();
        }}, 'getVoices', origGetVoices);
      }}
    }}
  }} catch (_) {{}}
",
            voices = self.speech_voices_json,
        );
    }

    fn push_css_media_queries(&self, out: &mut String) {
        let scheme = self
            .color_scheme
            .map_or_else(|| "null".to_owned(), |s| js_str(s.as_str()));
        let motion = self
            .reduced_motion
            .map_or_else(|| "null".to_owned(), |m| js_str(m.as_str()));
        let gamut = self
            .color_gamut
            .as_deref()
            .map_or_else(|| "null".to_owned(), js_str);
        let hdr = self.hdr;
        let _ = writeln!(
            out,
            r"  // 15. CSS Media Queries (matchMedia overrides)
  try {{
    const targetScheme = {scheme};
    const targetMotion = {motion};
    const targetGamut = {gamut};
    const targetHdr = {hdr};
    if (typeof window.matchMedia === 'function') {{
      const origMatchMedia = window.matchMedia;
      window.matchMedia = makeNative(function matchMedia(query) {{
        const mql = origMatchMedia.apply(this, arguments);
        const q = String(query || '').toLowerCase();
        let override = null;
        if (targetScheme && q.includes('prefers-color-scheme')) {{
          override = q.includes(targetScheme);
        }} else if (targetMotion && q.includes('prefers-reduced-motion')) {{
          override = q.includes(targetMotion);
        }} else if (targetGamut && q.includes('color-gamut')) {{
          override = q.includes(targetGamut) || (targetGamut === 'rec2020' && (q.includes('p3') || q.includes('srgb'))) || (targetGamut === 'p3' && q.includes('srgb'));
        }} else if (q.includes('dynamic-range')) {{
          override = q.includes('high') ? targetHdr : true;
        }}
        if (override !== null) {{
          try {{
            Object.defineProperty(mql, 'matches', {{ get: () => override, configurable: true }});
          }} catch (_) {{}}
        }}
        return mql;
      }}, 'matchMedia', origMatchMedia);
    }}
  }} catch (_) {{}}
",
        );
    }

    fn push_worker_spoofing(&self, out: &mut String) {
        let ua = self
            .user_agent
            .as_deref()
            .map_or_else(|| "null".to_owned(), js_str);
        let platform = js_str(&self.platform);
        let hints_json = self
            .client_hints
            .as_ref()
            .map_or_else(|| "null".to_owned(), |h| js_json(h, "null"));
        let _ = writeln!(
            out,
            r#"  // 17. Worker & SharedWorker Navigator Consistency
  try {{
    const wCfg = {{
      ua: {ua},
      platform: {platform},
      languages: {langs},
      hw: {hw},
      mem: {mem},
      hints: {hints_json}
    }};
    const prelude = '(function(c){{try{{const np=Object.getPrototypeOf(self.navigator);const dg=(k,v)=>Object.defineProperty(np,k,{{get:()=>v,configurable:true}});if(c.ua)dg("userAgent",c.ua);dg("platform",c.platform);dg("languages",Object.freeze(c.languages));dg("language",c.languages[0]||"en-US");dg("hardwareConcurrency",c.hw);if(c.mem!==null)dg("deviceMemory",c.mem);dg("webdriver",false);if(c.hints&&self.navigator.userAgentData){{const uad=self.navigator.userAgentData;const orig=uad.getHighEntropyValues;if(orig)uad.getHighEntropyValues=function(h){{return orig.call(this,h).then((r)=>Object.assign({{}},r,{{architecture:c.hints.architecture,bitness:c.hints.bitness,model:c.hints.model,platform:c.hints.platform,platformVersion:c.hints.platform_version,uaFullVersion:c.hints.ua_full_version,fullVersionList:c.hints.full_version_list}}));}};}}}}catch(_){{}}}})(' + JSON.stringify(wCfg) + ');\n';
    const wrapWorkerCtor = (Ctor, name) => {{
      if (typeof Ctor !== 'function') return Ctor;
      return new Proxy(Ctor, {{
        construct(target, args, newTarget) {{
          try {{
            const urlArg = args[0];
            const opts = args[1];
            const isModule = opts && opts.type === 'module';
            if (!isModule && typeof urlArg === 'string' && !urlArg.startsWith('data:')) {{
              const abs = new URL(urlArg, location.href).href;
              const code = prelude + 'importScripts(' + JSON.stringify(abs) + ');';
              const blobUrl = URL.createObjectURL(new Blob([code], {{ type: 'application/javascript' }}));
              const patchedArgs = [blobUrl].concat(args.slice(1));
              return Reflect.construct(target, patchedArgs, newTarget);
            }}
          }} catch (_) {{}}
          return Reflect.construct(target, args, newTarget);
        }}
      }});
    }};
    if (typeof window.Worker === 'function') window.Worker = wrapWorkerCtor(window.Worker, 'Worker');
    if (typeof window.SharedWorker === 'function') window.SharedWorker = wrapWorkerCtor(window.SharedWorker, 'SharedWorker');
  }} catch (_) {{}}
"#,
            langs = self.languages_json,
            hw = self.hw_concurrency,
            mem = self.device_memory.map_or_else(|| "null".to_owned(), js_num),
        );
    }

    fn push_window_geometry(&self, out: &mut String) {
        let chrome_h = self.outer_chrome_height;
        let _ = writeln!(
            out,
            r"  // 21. Window Outer/Inner Geometry Coherence
  try {{
    const chromeHeight = {chrome_h};
    if (window.outerWidth === 0 || window.outerWidth < window.innerWidth) {{
      defineGetter(window, 'outerWidth', () => Math.max(window.innerWidth, {sw}));
    }}
    if (window.outerHeight === 0 || window.outerHeight <= window.innerHeight) {{
      defineGetter(window, 'outerHeight', () => Math.min({sh}, window.innerHeight + chromeHeight));
    }}
  }} catch (_) {{}}
",
            sw = self.display.screen_w,
            sh = self.display.screen_h,
        );
    }

    fn push_mouse_coord_guard(&self, out: &mut String) {
        let chrome_h = self.outer_chrome_height;
        let _ = writeln!(
            out,
            r"  // 26. MouseEvent screenX/screenY Coordinate Alignment
  try {{
    if (typeof MouseEvent !== 'undefined') {{
      const sxDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'screenX');
      const syDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'screenY');
      const cxDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'clientX');
      const cyDesc = Object.getOwnPropertyDescriptor(MouseEvent.prototype, 'clientY');
      if (sxDesc && sxDesc.get && syDesc && syDesc.get && cxDesc && cxDesc.get && cyDesc && cyDesc.get) {{
        Object.defineProperty(MouseEvent.prototype, 'screenX', {{
          get: makeNative(function screenX() {{
            const sx = sxDesc.get.call(this);
            const cx = cxDesc.get.call(this);
            const sy = syDesc.get.call(this);
            const cy = cyDesc.get.call(this);
            if (sx === cx && sy === cy) return cx + (window.screenX || 0);
            return sx;
          }}, 'get screenX', sxDesc.get),
          configurable: true
        }});
        Object.defineProperty(MouseEvent.prototype, 'screenY', {{
          get: makeNative(function screenY() {{
            const sx = sxDesc.get.call(this);
            const cx = cxDesc.get.call(this);
            const sy = syDesc.get.call(this);
            const cy = cyDesc.get.call(this);
            if (sx === cx && sy === cy) return cy + (window.screenY || 0) + {chrome_h};
            return sy;
          }}, 'get screenY', syDesc.get),
          configurable: true
        }});
      }}
    }}
  }} catch (_) {{}}
",
        );
    }
}
