use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use seleniumbase_rs::sb_cdp::human::humanize::Rng;

use super::super::mimic::{RecordedRendering, Specimen};
use super::super::{
    AudioNoise, BrowserBrand, BrowserType, CanvasNoise, Dimension, FingerprintError,
    KeyboardLayout, OsType, Spoof, StealthPolicy, WebGl, languages_for_locale, os_of_user_agent,
};
use super::fields::{
    BrowserTypeOrigin, Fields, draw_random, draw_randomized_fields, has_random, refuse_useless_off,
    stable_seed,
};
use super::mimic_resolve::{
    PersonaHints, rendering_seed, resolve_mimics_in_fields, seed_for_recording,
};
use super::version::{
    AlignmentVersions, align_client_hints, aligned_core_version, rewrite_user_agent,
};

/// Tracks whether a caller explicitly pinned the browser version rather than
/// inheriting an offline preset or randomized draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::identity::fingerprint) enum VersionPinState {
    Pinned,
    Unpinned,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct VersionPin(pub(super) bool);

impl PartialEq for VersionPin {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Tracks whether a caller explicitly configured `connection` rather than inheriting
/// a preset or randomized default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::identity::fingerprint) enum ConnectionPinState {
    Explicit,
    Default,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ConnectionPin(pub(super) bool);

impl PartialEq for ConnectionPin {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct MimicTrack(pub(super) BTreeMap<&'static str, Specimen>);

impl PartialEq for MimicTrack {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

#[derive(Clone)]
pub(super) struct PolicyChange(
    pub(super) Arc<dyn Fn(StealthPolicy) -> StealthPolicy + Send + Sync>,
);

impl fmt::Debug for PolicyChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyChange")
    }
}

/// Defines the read accessors of [`Fingerprint`](super::Fingerprint), one per setting.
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

/// Defines the builder methods of the settings that take `impl Into<Spoof<T>>`.
macro_rules! setters {
    ($($(#[$doc:meta])* $name:ident: $ty:ty;)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub fn $name(mut self, value: impl Into<Spoof<$ty>>) -> Self {
                self.fields.$name = value.into();
                self.mimics.remove(stringify!($name));
                self
            }
        )*
    };
}

/// Defines thin preset constructors delegating to `presets`.
macro_rules! preset_fns {
    ($($(#[$doc:meta])* $name:ident;)*) => {
        $(
            $(#[$doc])*
            pub fn $name() -> Self {
                Self::from_preset_fields(presets::$name())
            }
        )*
    };
}

/// Defines policy toggle shortcuts forwarded to `change_policy`.
macro_rules! policy_toggle_setters {
    ($($(#[$doc:meta])* $name:ident;)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub fn $name(self, on: bool) -> Self {
                self.change_policy(move |p| p.$name(on))
            }
        )*
    };
}

pub(super) use {accessors, policy_toggle_setters, preset_fns, setters};

pub(super) fn fields_is_masked(fields: &Fields, dimension: Dimension) -> bool {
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
            fields.global_privacy_control.is_set(),
            fields.do_not_track.is_set(),
        ]
        .contains(&true),
        Dimension::Localization => {
            fields.locale.is_set() || fields.languages.is_set() || fields.accept_languages.is_set()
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

pub(super) fn align_fields_version(
    fields: &mut Fields,
    browser_type: BrowserType,
    brand: BrowserBrand,
    aligned: &AlignmentVersions,
) {
    fields.core_version = aligned_core_version(browser_type, brand, fields.core_version, aligned);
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
}

pub(super) fn normalize_from_fields(fields: &mut Fields) -> (StealthPolicy, bool) {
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
    (policy, version_pinned)
}

pub(super) fn apply_recording_fields(
    fields: &mut Fields,
    seed: &mut Option<u64>,
    version_pinned: &mut bool,
    mimics: &mut BTreeMap<&'static str, Specimen>,
    recording: &RecordedRendering,
) {
    if let Some(ua) = &recording.user_agent {
        *version_pinned = true;
        fields.user_agent = Spoof::Value(ua.clone());
        mimics.remove("user_agent");
    }
    if let Some(platform) = &recording.platform {
        fields.platform = Spoof::Value(platform.clone());
        mimics.remove("platform");
    }
    if let (Some(vendor), Some(renderer)) = (&recording.webgl_vendor, &recording.webgl_renderer) {
        fields.webgl = Spoof::Value(WebGl {
            vendor: Some(vendor.clone()),
            renderer: Some(renderer.clone()),
            ..WebGl::default()
        });
        mimics.remove("webgl");
    }
    if recording.canvas_hash.is_some() || recording.audio_sum.is_some() {
        if seed.is_none() {
            *seed = Some(seed_for_recording(recording, &recording.name));
        }
        if recording.canvas_hash.is_some() && fields.canvas_noise.is_none() {
            fields.canvas_noise = Some(CanvasNoise::Persistent);
        }
        if recording.audio_sum.is_some() && fields.audio_noise.is_none() {
            fields.audio_noise = Some(AudioNoise::Persistent);
        }
    }
    if recording.provenance.browser.starts_with("Firefox/")
        || recording.provenance.browser.starts_with("Safari/")
    {
        fields.client_hints = Spoof::Off;
        mimics.remove("client_hints");
    }
}

pub(super) enum WebGlPart {
    Vendor(String),
    Renderer(String),
}

pub(super) fn update_webgl_part(fields: &mut Fields, part: WebGlPart) {
    let mut gl = match std::mem::take(&mut fields.webgl) {
        Spoof::Value(gl) => gl,
        _ => WebGl::default(),
    };
    match part {
        WebGlPart::Vendor(vendor) => gl.vendor = Some(vendor),
        WebGlPart::Renderer(renderer) => gl.renderer = Some(renderer),
    }
    fields.webgl = Spoof::Value(gl);
}

fn finalize_drawn_defaults(fields: &mut Fields) {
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
}

pub(super) fn build_randomized_fields(
    brand: Option<BrowserBrand>,
    os: OsType,
    seed: u64,
    major: Option<u32>,
) -> Fields {
    let mut fields = Fields {
        os_type: Some(os),
        browser_brand: brand,
        core_version: major.filter(|_| os != OsType::Ios),
        seed: Some(seed),
        user_agent: Spoof::Random,
        platform: Spoof::Random,
        hardware_concurrency: Spoof::Random,
        device_memory: Spoof::Random,
        max_touch_points: Spoof::Random,
        vendor: Spoof::Random,
        locale: Spoof::Random,
        languages: Spoof::Random,
        accept_languages: Spoof::Random,
        timezone: Spoof::Random,
        keyboard_layout: Spoof::Random,
        geolocation: Spoof::Random,
        screen: Spoof::Random,
        pixel_ratio: Spoof::Random,
        color_depth: Spoof::Random,
        media_features: Spoof::Random,
        webgl: Spoof::Random,
        client_hints: Spoof::Random,
        battery: Spoof::Random,
        connection: Spoof::Random,
        storage_quota: Spoof::Random,
        speech_voices: Spoof::Random,
        bluetooth: Spoof::Random,
        policy: StealthPolicy::balanced(),
        ..Fields::default()
    };
    if let Some(brand) = fields.browser_brand {
        fields.browser_type = brand.browser_type(os);
    }
    draw_randomized_fields(&mut fields, os, seed);
    finalize_drawn_defaults(&mut fields);
    fields
}

pub(super) struct BuildRequest {
    pub(super) fields: Fields,
    pub(super) browser_type_set: bool,
    pub(super) version_pinned: VersionPinState,
    pub(super) seed: Option<u64>,
    pub(super) policy: StealthPolicy,
    pub(super) changes: Vec<PolicyChange>,
    pub(super) mimics: BTreeMap<&'static str, Specimen>,
}

pub(super) fn build_fingerprint_fields(
    request: BuildRequest,
) -> Result<(Fields, VersionPinState, BTreeMap<&'static str, Specimen>), FingerprintError> {
    let BuildRequest {
        mut fields,
        browser_type_set,
        mut version_pinned,
        seed,
        mut policy,
        changes,
        mut mimics,
    } = request;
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

    let random = has_random(&fields);
    let mimics_present = super::mimic_resolve::has_mimics(&fields);
    let seed = seed.unwrap_or_else(|| {
        if let Some(rec_seed) = rendering_seed(&fields) {
            rec_seed
        } else if random {
            Rng::from_entropy().next_u64()
        } else if mimics_present {
            fields
                .user_agent
                .specimen()
                .or_else(|| fields.webgl.specimen())
                .or_else(|| fields.timezone.specimen())
                .or_else(|| fields.platform.specimen())
                .map_or_else(
                    || stable_seed(&fields),
                    |s| super::super::fnv1a(s.name().as_bytes()),
                )
        } else {
            stable_seed(&fields)
        }
    });
    fields.seed = Some(seed);

    let os_type_set = fields.os_type.is_some();
    if mimics_present {
        if fields.user_agent.is_mimic() {
            version_pinned = VersionPinState::Pinned;
        }
        resolve_mimics_in_fields(
            &mut fields,
            &mut mimics,
            seed,
            PersonaHints {
                browser_type_set,
                os_type_set,
            },
        )?;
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

    if random {
        let origin = if browser_type_set {
            BrowserTypeOrigin::Explicit
        } else {
            BrowserTypeOrigin::Inferred
        };
        draw_random(&mut fields, origin)?;
    }

    finalize_drawn_defaults(&mut fields);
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
    Ok((fields, version_pinned, mimics))
}
