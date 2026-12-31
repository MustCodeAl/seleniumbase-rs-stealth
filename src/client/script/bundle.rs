//! Compiled JavaScript stealth bundles backed directly by [`EvasionRegistry`].

use super::options::StealthScriptOptions;
use crate::client::providers::{EvasionContext, cached_default_registry, omit_for_session};
use crate::identity::fingerprint::generator::default_fonts_for_os;
use crate::identity::fingerprint::randomize::PRESET_CHROMIUM_MAJOR;
use crate::identity::fingerprint::{
    BrowserType, ClientHintsHighEntropy, Fingerprint, GeneratedFingerprint, OsType,
    ProfileFingerprint, Spoof,
};
use crate::identity::ua::UserAgentInfo;

/// Bundle of JavaScript injection scripts for stealth evasions, assembled from
/// the single-source [`EvasionRegistry`](crate::client::providers::EvasionRegistry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthScriptBundle {
    script: String,
    worker_script: String,
}

impl StealthScriptBundle {
    /// Creates a stealth bundle directly from a validated core [`Fingerprint`].
    #[must_use]
    pub fn new(fingerprint: &Fingerprint) -> Self {
        Self::from_fingerprint_with(fingerprint, &StealthScriptOptions::default())
    }

    /// Creates a stealth bundle from a core [`Fingerprint`] with selective
    /// [`StealthScriptOptions`].
    #[must_use]
    pub fn from_fingerprint_with(
        fingerprint: &Fingerprint,
        options: &StealthScriptOptions,
    ) -> Self {
        let prepared = prepare_fingerprint(fingerprint);
        compile(&prepared, options)
    }

    /// Wraps precomputed document and worker scripts (used internally when
    /// `StealthLayer` wraps a [`StealthPlan`](crate::client::StealthPlan)).
    #[must_use]
    pub(crate) const fn from_raw(script: String, worker_script: String) -> Self {
        Self {
            script,
            worker_script,
        }
    }

    /// Renders only the `WorkerGlobalScope`-safe script for a validated core [`Fingerprint`]
    /// without compiling the full page script.
    #[must_use]
    pub fn worker_script_for_fingerprint(fingerprint: &Fingerprint) -> String {
        let prepared = prepare_fingerprint(fingerprint);
        let ctx = EvasionContext::new(&prepared);
        cached_default_registry().worker_bootstrap(&ctx)
    }

    /// Renders the `WorkerGlobalScope`-safe script for a real-Chrome CDP session, omitting
    /// browser-owned desktop Chromium providers (matching [`session_script`](crate::client::evasions::session_script)).
    #[must_use]
    pub(crate) fn worker_script_for_session(fingerprint: &Fingerprint) -> String {
        let prepared = prepare_fingerprint(fingerprint);
        let ctx = EvasionContext::new(&prepared);
        cached_default_registry()
            .worker_bootstrap_filtered(&ctx, |name| !omit_for_session(fingerprint, name))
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
        let effective_opts = apply_profile_toggles(&generated.profile, options);
        let extra_fonts = (!generated.fonts.is_empty()).then_some(generated.fonts.as_slice());
        let prepared = prepare_fingerprint_with_fonts(&generated.fingerprint, extra_fonts);
        compile(&prepared, &effective_opts)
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
        let fp = fingerprint_from_profile(profile);
        let effective_opts = apply_profile_toggles(profile, options);
        let prepared = prepare_fingerprint(&fp);
        compile(&prepared, &effective_opts)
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

fn compile(fingerprint: &Fingerprint, options: &StealthScriptOptions) -> StealthScriptBundle {
    let ctx = EvasionContext::new(fingerprint);
    let registry = cached_default_registry();
    let script = registry.bootstrap_filtered(&ctx, |name| enables_provider(options, name));
    let worker_script = if options.worker_spoofing {
        registry.worker_bootstrap_filtered(&ctx, |name| enables_provider(options, name))
    } else {
        String::new()
    };
    StealthScriptBundle {
        script,
        worker_script,
    }
}

fn apply_profile_toggles(
    profile: &ProfileFingerprint,
    options: &StealthScriptOptions,
) -> StealthScriptOptions {
    let mut effective = options.clone();
    if !profile.webgpu_enabled {
        effective.webgpu = false;
    }
    if !profile.worker_spoofing {
        effective.worker_spoofing = false;
    }
    effective
}

/// Maps each built-in [`EvasionProvider`](crate::client::providers::EvasionProvider) name to the
/// corresponding [`StealthScriptOptions`] flags.
fn enables_provider(options: &StealthScriptOptions, name: &str) -> bool {
    match name {
        "native_tostring" | "navigator_props" => true,
        "webdriver" => options.webdriver,
        "cdp_markers" => {
            options.webdriver || options.error_stack_scrub || options.console_debug_guard
        }
        "chrome_runtime" => options.chrome_runtime,
        "permissions" | "geolocation" => options.permissions,
        "plugins" => options.plugins_mime,
        "api_presence" | "bluetooth" => {
            options.navigator_extras || options.hardware_apis || options.clipboard_guard
        }
        "window_geometry" => {
            options.window_geometry || options.screen_geometry || options.mouse_coord_guard
        }
        "webgl" => options.webgl || options.webgl_shader_precision,
        "webgpu" => options.webgpu,
        "canvas_noise" => {
            options.canvas_noise || options.offscreen_canvas || options.canvas_toblob_guard
        }
        "dom_rect" => options.dom_rect_noise || options.svg_noise || options.performance_jitter,
        "audio_noise" => options.audio_noise,
        "webrtc" => options.webrtc_guard,
        "battery" => options.battery,
        "connection" => options.navigator_extras,
        "media_devices" => options.media_devices,
        "fonts" => options.fonts,
        "speech" => options.speech_voices,
        "headless" => {
            options.visibility_guard || options.fullscreen_guard || options.history_length_guard
        }
        "prepare_stack_trace" => options.error_stack_scrub,
        "client_hints" => options.client_hints,
        "media_codecs" => options.codec_support || options.media_capabilities,
        "timezone" => options.intl_timezone || options.timezone_offset,
        "localization" => options.intl_timezone,
        "keyboard_layout" => options.keyboard_layout,
        "storage_quota" => options.storage_quota,
        "hairline" => options.css_media_queries || options.pointer_capabilities,
        "pointer_capabilities" => options.pointer_capabilities,
        "iframe" => options.iframe_content_window || options.iframe_srcdoc_guard,
        "attach_shadow" => options.iframe_srcdoc_guard,
        "tracker_block" => options.beacon_guard,
        _ => true,
    }
}

/// Converts `profile` into a coherent [`Fingerprint`] for registry assembly, falling back to a
/// minimal builder carrying the profile's core identity fields if strict validation rejects an
/// unusual custom profile.
fn fingerprint_from_profile(profile: &ProfileFingerprint) -> Fingerprint {
    if let Ok(fp) = profile.to_fingerprint() {
        return fp;
    }
    let os = profile.os.unwrap_or(OsType::Windows);
    let browser = profile.browser.unwrap_or(if os == OsType::Ios {
        BrowserType::MobileSafari
    } else {
        BrowserType::Chromium
    });
    let mut builder = Fingerprint::builder().os_type(os).browser_type(browser);
    if let Some(brand) = profile.browser_brand {
        builder = builder.browser_brand(brand);
    }
    if let Some(ua) = &profile.user_agent {
        builder = builder.user_agent(ua.as_str());
    }
    if let Some(platform) = &profile.platform {
        builder = builder.platform(platform.as_str());
    }
    if let Some(hw) = profile.hardware_concurrency {
        builder = builder.hardware_concurrency(hw);
    }
    if let Some(tz) = &profile.timezone {
        builder = builder.timezone(tz.as_str());
    }
    if let Some(dnt) = &profile.do_not_track {
        builder = builder.do_not_track(dnt.as_str());
    }
    if let Some(gpc) = profile.global_privacy_control {
        builder = builder.global_privacy_control(gpc);
    }
    if profile.client_hints_disabled || !browser.is_chromium() || os == OsType::Ios {
        builder = builder.client_hints(Spoof::Off);
    }
    builder.build().unwrap_or_else(|error| {
        tracing::debug!(%error, "profile fallback fingerprint build failed; using default");
        Fingerprint::default()
    })
}

/// Prepares a [`Fingerprint`] for standalone JS bundle compilation: resolves mimics, turns off
/// `native_spoofing` so JS covers UA/platform/Client Hints/screen/timezone directly, and populates
/// Chromium brand Client Hints when left `Natural`.
fn prepare_fingerprint(fp: &Fingerprint) -> Fingerprint {
    prepare_fingerprint_with_fonts(fp, None)
}

fn prepare_fingerprint_with_fonts(fp: &Fingerprint, extra_fonts: Option<&[String]>) -> Fingerprint {
    let resolved = fp.resolved_mimics_cow();
    let mut builder = resolved.to_builder().native_spoofing(false);
    if resolved.fonts().is_natural() {
        let fonts = match extra_fonts {
            Some(list) if !list.is_empty() => list.to_vec(),
            _ => default_fonts_for_os(resolved.os_type()),
        };
        builder = builder.fonts(fonts);
    }
    if resolved.browser_type().is_chromium()
        && resolved.os_type() != OsType::Ios
        && resolved.client_hints().is_natural()
    {
        let major = resolved
            .core_version()
            .or_else(|| {
                resolved
                    .user_agent()
                    .as_str()
                    .and_then(|ua| UserAgentInfo::parse(ua).chromium_major())
            })
            .unwrap_or(PRESET_CHROMIUM_MAJOR);
        builder = builder.client_hints(
            ClientHintsHighEntropy::for_brand(resolved.os_type(), resolved.browser_brand(), major)
                .into_core(),
        );
    }
    builder.build().unwrap_or_else(|error| {
        tracing::debug!(%error, "standalone JS fingerprint prep build failed; keeping resolved");
        resolved.into_owned()
    })
}
