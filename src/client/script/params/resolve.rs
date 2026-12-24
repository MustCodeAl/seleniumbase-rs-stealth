use std::borrow::Cow;

use crate::client::script::guards::{fresh_entropy, js_json, stable_profile_seed};
use crate::identity::fingerprint::generator::{
    AUDIO_RATE_DEFAULT_HZ, AUDIO_RATE_LINUX_ANDROID_HZ, DEFAULT_COLOR_DEPTH,
    DESKTOP_TASKBAR_HEIGHT, MOBILE_TOUCH_POINTS,
};
use crate::identity::fingerprint::profile::DEFAULT_DEVICE_MEMORY_GB;
use crate::identity::fingerprint::randomize::PRESET_CHROMIUM_MAJOR;
use crate::identity::fingerprint::{
    AudioMetadata, AudioNoise, BatteryMetadata, BrowserBrand, BrowserType, CanvasNoise,
    ClientHintsHighEntropy, ColorScheme, DisplayMetadata, GpuMetadata, MediaDeviceMetadata,
    NetworkMetadata, OsType, ProfileFingerprint, ReducedMotion, WebGlParameters, WebGpuMetadata,
    WebRtcPolicy,
};

const AUDIO_SEED_MASK: u64 = 0x5DEE_CE66;
const DOM_SEED_MASK: u64 = 0xA5A5_5A5A;
const DEFAULT_HW_CONCURRENCY: u32 = 8;
const DEFAULT_PERFORMANCE_JITTER_MS: f64 = 0.05;
const DESKTOP_OUTER_CHROME_HEIGHT: u32 = 88;

pub(super) struct DisplayResolved<'a> {
    pub(super) screen_w: u32,
    pub(super) screen_h: u32,
    pub(super) avail_w: u32,
    pub(super) avail_h: u32,
    pub(super) pixel_ratio: f64,
    pub(super) color_depth: u32,
    pub(super) orientation_type: &'a str,
    pub(super) orientation_angle: u32,
}

pub(super) struct GraphicsResolved<'a> {
    pub(super) unmasked_vendor: &'a str,
    pub(super) unmasked_renderer: &'a str,
    pub(super) extensions_json: String,
    pub(super) webgl_params: Cow<'a, WebGlParameters>,
    pub(super) webgpu: Cow<'a, WebGpuMetadata>,
}

fn resolve_display<'a>(
    os: OsType,
    profile: &'a ProfileFingerprint,
    display: Option<&'a DisplayMetadata>,
) -> DisplayResolved<'a> {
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
        .map(|d| d.orientation.orientation_type.as_str())
        .or_else(|| {
            profile
                .screen_orientation
                .map(|o| o.orientation_type.as_str())
        })
        .unwrap_or(if screen_h > screen_w || os.is_mobile() {
            "portrait-primary"
        } else {
            "landscape-primary"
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

fn resolve_graphics<'a>(
    os: OsType,
    profile: &'a ProfileFingerprint,
    gpu: Option<&'a GpuMetadata>,
    webgpu: Option<&'a WebGpuMetadata>,
) -> GraphicsResolved<'a> {
    let unmasked_vendor = gpu
        .map(|g| g.vendor.as_str())
        .or(profile.webgl_vendor.as_deref())
        .unwrap_or(match os {
            OsType::Macos => "Google Inc. (Apple)",
            OsType::Ios => "Apple Inc.",
            OsType::Android => "Qualcomm",
            OsType::Linux => "Google Inc. (Intel)",
            _ => "Google Inc. (NVIDIA)",
        });
    let unmasked_renderer = gpu
        .map(|g| g.renderer.as_str())
        .or(profile.webgl_renderer.as_deref())
        .unwrap_or(match os {
            OsType::Macos => "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
            OsType::Ios => "Apple GPU",
            OsType::Android => "Adreno (TM) 740",
            OsType::Linux => "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)",
            _ => "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        });
    let extensions = gpu
        .map(|g| &g.extensions)
        .filter(|e| !e.is_empty())
        .unwrap_or(&profile.webgl_extensions);
    let webgl_params = match gpu {
        Some(g) => Cow::Borrowed(&g.parameters),
        None => Cow::Owned(WebGlParameters::for_gpu(
            os,
            unmasked_vendor,
            unmasked_renderer,
        )),
    };
    let webgpu = match webgpu {
        Some(w) => Cow::Borrowed(w),
        None => Cow::Owned(WebGpuMetadata::for_gpu(
            os,
            unmasked_vendor,
            unmasked_renderer,
        )),
    };

    GraphicsResolved {
        unmasked_vendor,
        unmasked_renderer,
        extensions_json: js_json(extensions, "[]"),
        webgl_params,
        webgpu,
    }
}

pub(super) struct ScriptParams<'a> {
    pub(super) os: OsType,
    pub(super) browser: BrowserType,
    pub(super) brand: BrowserBrand,
    pub(super) oscpu: Option<&'a str>,
    pub(super) build_id: Option<&'a str>,
    pub(super) vendor: Option<&'a str>,
    pub(super) product_sub: Option<&'a str>,
    pub(super) canvas_seed: u64,
    pub(super) canvas_density: u32,
    pub(super) audio_seed: u64,
    pub(super) audio_noise_enabled: bool,
    pub(super) dom_seed: u64,
    pub(super) user_agent: Option<&'a str>,
    pub(super) languages_json: String,
    pub(super) primary_lang: &'a str,
    pub(super) platform: &'a str,
    pub(super) hw_concurrency: u32,
    pub(super) device_memory: Option<f64>,
    pub(super) max_touch_points: u32,
    pub(super) display: DisplayResolved<'a>,
    pub(super) graphics: GraphicsResolved<'a>,
    pub(super) client_hints: Option<Cow<'a, ClientHintsHighEntropy>>,
    pub(super) audio: Cow<'a, AudioMetadata>,
    pub(super) media_devices_json: String,
    pub(super) battery: Option<&'a BatteryMetadata>,
    pub(super) network: Option<&'a NetworkMetadata>,
    pub(super) fonts_json: String,
    pub(super) do_not_track: Option<&'a str>,
    pub(super) pdf_viewer_enabled: Option<bool>,
    pub(super) color_scheme: Option<ColorScheme>,
    pub(super) reduced_motion: Option<ReducedMotion>,
    pub(super) color_gamut: Option<String>,
    pub(super) hdr: bool,
    pub(super) speech_voices_json: String,
    pub(super) performance_jitter_ms: f64,
    pub(super) worker_spoofing: bool,
    pub(super) timezone: Option<&'a str>,
    pub(super) webrtc_policy: Option<WebRtcPolicy>,
    pub(super) storage_quota_gb: Option<u64>,
    pub(super) outer_chrome_height: u32,
    pub(super) history_min_length: u32,
}

impl<'a> ScriptParams<'a> {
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
        client_hints: Option<&'a ClientHintsHighEntropy>,
    ) -> Option<Cow<'a, ClientHintsHighEntropy>> {
        if profile.client_hints_disabled || !browser.is_chromium() || os == OsType::Ios {
            return None;
        }
        Some(match client_hints {
            Some(ch) => Cow::Borrowed(ch),
            None => {
                let major = profile
                    .user_agent
                    .as_deref()
                    .and_then(|ua| ua.split_once("Chrome/"))
                    .and_then(|(_, rest)| rest.split('.').next())
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(PRESET_CHROMIUM_MAJOR);
                Cow::Owned(ClientHintsHighEntropy::for_brand(os, brand, major))
            }
        })
    }

    fn resolve_audio_metadata(
        os: OsType,
        profile: &ProfileFingerprint,
        audio: Option<&'a AudioMetadata>,
    ) -> Cow<'a, AudioMetadata> {
        match audio {
            Some(a) => Cow::Borrowed(a),
            None => Cow::Owned(AudioMetadata {
                sample_rate: profile.audio_sample_rate.unwrap_or(
                    if matches!(os, OsType::Linux | OsType::Android) {
                        AUDIO_RATE_LINUX_ANDROID_HZ
                    } else {
                        AUDIO_RATE_DEFAULT_HZ
                    },
                ),
                ..AudioMetadata::default()
            }),
        }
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
    pub(super) fn from_parts(
        profile: &'a ProfileFingerprint,
        gpu: Option<&'a GpuMetadata>,
        webgpu: Option<&'a WebGpuMetadata>,
        display: Option<&'a DisplayMetadata>,
        client_hints: Option<&'a ClientHintsHighEntropy>,
        audio: Option<&'a AudioMetadata>,
        media_devices: Option<&'a MediaDeviceMetadata>,
        battery: Option<&'a BatteryMetadata>,
        network: Option<&'a NetworkMetadata>,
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
        let languages_json = if profile.languages.is_empty() {
            "[\"en-US\",\"en\"]".to_owned()
        } else {
            js_json(&profile.languages, "[\"en-US\",\"en\"]")
        };
        let primary_lang = profile.languages.first().map_or("en-US", String::as_str);

        Self {
            os,
            browser,
            brand,
            oscpu: profile.oscpu.as_deref(),
            build_id: profile.build_id.as_deref(),
            vendor: profile.vendor.as_deref(),
            product_sub: profile.product_sub.as_deref(),
            canvas_seed,
            canvas_density,
            audio_seed,
            audio_noise_enabled,
            dom_seed: base_seed ^ DOM_SEED_MASK,
            user_agent: profile.user_agent.as_deref(),
            languages_json,
            primary_lang,
            platform: profile.platform.as_deref().unwrap_or_else(|| os.platform()),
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
                battery
            },
            network: if !browser.is_chromium() || os == OsType::Ios {
                None
            } else {
                network
            },
            fonts_json: js_json(&profile.fonts, "[]"),
            do_not_track: profile.do_not_track.as_deref(),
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
            timezone: profile.timezone.as_deref(),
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
}
