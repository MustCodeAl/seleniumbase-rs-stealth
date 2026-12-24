mod environment;
mod graphics;
mod resolve;

use super::guards::{
    push_beacon_guard, push_canvas_toblob_guard, push_clipboard_guard, push_codec_support,
    push_console_debug_guard, push_fullscreen_guard, push_hardware_apis, push_iframe_srcdoc_guard,
    push_keyboard_layout, push_markers_webdriver_and_stack, push_media_capabilities,
    push_native_helpers, push_visibility_guard, push_webgl_shader_precision,
};
use super::noise::{
    push_canvas_noise, push_dom_rects, push_history_length_guard, push_intl_timezone,
    push_offscreen_canvas_noise, push_performance_jitter, push_pointer_capabilities,
    push_storage_quota, push_svg_noise, push_timezone_offset, push_webrtc_guard,
};
use super::options::StealthScriptOptions;
#[cfg(test)]
use crate::identity::fingerprint::BrowserBrand;
use crate::identity::fingerprint::{Fingerprint, GeneratedFingerprint, OsType, ProfileFingerprint};
use resolve::ScriptParams;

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
        render_worker(&params, &StealthScriptOptions::default())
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
            script: render_with(&params, options),
            worker_script: render_worker(&params, options),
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
            script: render_with(&params, options),
            worker_script: render_worker(&params, options),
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

fn push_document_and_graphics(
    params: &ScriptParams<'_>,
    options: &StealthScriptOptions,
    out: &mut String,
) {
    if options.navigator_extras {
        environment::push_navigator_extras(params, out);
    }
    if options.plugins_mime {
        environment::push_plugins_mime(params, out);
    }
    if options.client_hints {
        environment::push_client_hints(params, out);
    }
    if options.screen_geometry {
        environment::push_screen(params, out);
    }
    if options.css_media_queries {
        environment::push_css_media_queries(params, out);
    }
    if options.dom_rect_noise {
        push_dom_rects(out, params.dom_seed);
    }
    if options.canvas_noise {
        push_canvas_noise(out, params.canvas_seed, params.canvas_density);
    }
    if options.offscreen_canvas {
        push_offscreen_canvas_noise(out, params.canvas_seed, params.canvas_density);
    }
    if options.fonts {
        graphics::push_fonts_and_measure_text(params, out);
    }
    if options.webgl {
        graphics::push_webgl_parameters(params, out);
        graphics::push_webgl_extras(params, out);
    }
    if options.webgpu && params.browser.is_chromium() && params.os != OsType::Ios {
        graphics::push_webgpu(params, out);
    }
    if options.audio_noise {
        graphics::push_audio_context(params, out);
        graphics::push_audio_signal_noise(params, out);
    }
}

fn push_environment_and_guards(
    params: &ScriptParams<'_>,
    options: &StealthScriptOptions,
    out: &mut String,
) {
    if options.media_devices || options.battery || options.navigator_extras {
        environment::push_devices_battery_network(params, out);
    }
    if options.speech_voices {
        environment::push_speech_voices(params, out);
    }
    if options.performance_jitter {
        push_performance_jitter(out, params.performance_jitter_ms, params.dom_seed);
    }
    if options.worker_spoofing && params.worker_spoofing {
        environment::push_worker_spoofing(params, out);
    }
    if options.intl_timezone {
        push_intl_timezone(out, params.timezone, params.primary_lang);
    }
    if options.webrtc_guard {
        push_webrtc_guard(out, params.webrtc_policy);
    }
    if options.svg_noise {
        push_svg_noise(out, params.dom_seed);
    }
    if options.window_geometry {
        environment::push_window_geometry(params, out);
    }
    if options.storage_quota {
        push_storage_quota(out, params.os, params.storage_quota_gb);
    }
    if options.hardware_apis && params.browser.is_chromium() && !params.os.is_mobile() {
        push_hardware_apis(out);
    }
    if options.visibility_guard {
        push_visibility_guard(out);
    }
    if options.console_debug_guard {
        push_console_debug_guard(out);
    }
    if options.mouse_coord_guard {
        environment::push_mouse_coord_guard(params, out);
    }
    if options.codec_support {
        push_codec_support(out, params.browser);
    }
    if options.timezone_offset {
        push_timezone_offset(out, params.timezone);
    }
    if options.iframe_srcdoc_guard {
        push_iframe_srcdoc_guard(out);
    }
    if options.history_length_guard {
        push_history_length_guard(out, params.history_min_length);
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
    if options.keyboard_layout && params.browser.is_chromium() && !params.os.is_mobile() {
        push_keyboard_layout(out);
    }
    if options.clipboard_guard {
        push_clipboard_guard(out);
    }
    if options.fullscreen_guard {
        push_fullscreen_guard(out);
    }
    if options.pointer_capabilities {
        push_pointer_capabilities(out, params.os);
    }
    if options.beacon_guard {
        push_beacon_guard(out);
    }
    if options.chrome_runtime || options.permissions {
        environment::push_chrome_and_permissions(params, out);
    }
}

fn render_worker(params: &ScriptParams<'_>, options: &StealthScriptOptions) -> String {
    const WORKER_SCRIPT_CAPACITY_BYTES: usize = 8_192;
    let mut out = String::with_capacity(WORKER_SCRIPT_CAPACITY_BYTES);
    out.push_str("(function() {\n  'use strict';\n\n");
    push_native_helpers(&mut out);
    if options.webdriver {
        out.push_str(
            "  try {\n    const navProto = typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator);\n    defineGetter(navProto, 'webdriver', () => false);\n  } catch (_) {}\n\n",
        );
    }
    environment::push_navigator(params, &mut out);
    if options.client_hints {
        environment::push_client_hints(params, &mut out);
    }
    if options.webgl {
        graphics::push_webgl_parameters(params, &mut out);
    }
    if options.intl_timezone {
        push_timezone_offset(&mut out, params.timezone);
    }
    out.push_str("})();\n");
    out
}

fn render_with(params: &ScriptParams<'_>, options: &StealthScriptOptions) -> String {
    let mut out = String::with_capacity(INITIAL_SCRIPT_CAPACITY_BYTES);
    out.push_str("(function() {\n  'use strict';\n\n");
    push_native_helpers(&mut out);
    if options.webdriver || options.iframe_content_window || options.error_stack_scrub {
        push_markers_webdriver_and_stack(&mut out);
    }
    environment::push_navigator(params, &mut out);
    push_document_and_graphics(params, options, &mut out);
    push_environment_and_guards(params, options, &mut out);
    out.push_str("})();\n");
    out
}
