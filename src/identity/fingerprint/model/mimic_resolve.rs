use std::collections::BTreeMap;

use seleniumbase_rs::sb_cdp::human::humanize::Rng;

use super::super::mimic::{self, Machine, Rendering, Specimen};
use super::super::{
    BrowserBrand, BrowserType, FingerprintError, Geolocation, OsType, ScreenSize, Spoof,
    TASKBAR_HEIGHT, fnv1a, os_of_user_agent, randomize,
};
use super::fields::Fields;

const PLACE_GEO_SALT: u64 = 0x504C_4143_455F_4745;

/// Checks every `Spoof<T>` field on `fields` for any [`Spoof::Mimic`] state.
pub(super) fn has_mimics(fields: &Fields) -> bool {
    [
        fields.user_agent.is_mimic(),
        fields.platform.is_mimic(),
        fields.hardware_concurrency.is_mimic(),
        fields.device_memory.is_mimic(),
        fields.max_touch_points.is_mimic(),
        fields.vendor.is_mimic(),
        fields.oscpu.is_mimic(),
        fields.product_sub.is_mimic(),
        fields.build_id.is_mimic(),
        fields.app_version.is_mimic(),
        fields.global_privacy_control.is_mimic(),
        fields.do_not_track.is_mimic(),
        fields.locale.is_mimic(),
        fields.languages.is_mimic(),
        fields.accept_languages.is_mimic(),
        fields.timezone.is_mimic(),
        fields.keyboard_layout.is_mimic(),
        fields.screen.is_mimic(),
        fields.avail_screen.is_mimic(),
        fields.pixel_ratio.is_mimic(),
        fields.color_depth.is_mimic(),
        fields.media_features.is_mimic(),
        fields.webgl.is_mimic(),
        fields.media_devices.is_mimic(),
        fields.geolocation.is_mimic(),
        fields.fonts.is_mimic(),
        fields.proxy.is_mimic(),
        fields.webrtc.is_mimic(),
        fields.battery.is_mimic(),
        fields.connection.is_mimic(),
        fields.storage_quota.is_mimic(),
        fields.speech_voices.is_mimic(),
        fields.bluetooth.is_mimic(),
        fields.client_hints.is_mimic(),
    ]
    .contains(&true)
}

/// Returns `(setting, specimen)` for every field currently holding `Spoof::Mimic`.
fn mimic_entries(fields: &Fields) -> Vec<(&'static str, Specimen)> {
    let candidates: [(&'static str, Option<Specimen>); 34] = [
        ("user_agent", fields.user_agent.specimen()),
        ("platform", fields.platform.specimen()),
        (
            "hardware_concurrency",
            fields.hardware_concurrency.specimen(),
        ),
        ("device_memory", fields.device_memory.specimen()),
        ("max_touch_points", fields.max_touch_points.specimen()),
        ("vendor", fields.vendor.specimen()),
        ("oscpu", fields.oscpu.specimen()),
        ("product_sub", fields.product_sub.specimen()),
        ("build_id", fields.build_id.specimen()),
        ("app_version", fields.app_version.specimen()),
        (
            "global_privacy_control",
            fields.global_privacy_control.specimen(),
        ),
        ("do_not_track", fields.do_not_track.specimen()),
        ("locale", fields.locale.specimen()),
        ("languages", fields.languages.specimen()),
        ("accept_languages", fields.accept_languages.specimen()),
        ("timezone", fields.timezone.specimen()),
        ("keyboard_layout", fields.keyboard_layout.specimen()),
        ("screen", fields.screen.specimen()),
        ("avail_screen", fields.avail_screen.specimen()),
        ("pixel_ratio", fields.pixel_ratio.specimen()),
        ("color_depth", fields.color_depth.specimen()),
        ("media_features", fields.media_features.specimen()),
        ("webgl", fields.webgl.specimen()),
        ("media_devices", fields.media_devices.specimen()),
        ("geolocation", fields.geolocation.specimen()),
        ("fonts", fields.fonts.specimen()),
        ("proxy", fields.proxy.specimen()),
        ("webrtc", fields.webrtc.specimen()),
        ("battery", fields.battery.specimen()),
        ("connection", fields.connection.specimen()),
        ("storage_quota", fields.storage_quota.specimen()),
        ("speech_voices", fields.speech_voices.specimen()),
        ("bluetooth", fields.bluetooth.specimen()),
        ("client_hints", fields.client_hints.specimen()),
    ];
    candidates
        .into_iter()
        .filter_map(|(setting, specimen)| specimen.map(|s| (setting, s)))
        .collect()
}

/// Validates any unresolved `Spoof::Mimic` entries for `Fingerprint::validate`.
pub(super) fn validate_mimic_fields(fields: &Fields) -> Vec<String> {
    let mut errors = Vec::new();
    for (setting, specimen) in mimic_entries(fields) {
        let allowed = mimic::takes(setting);
        if !allowed.contains(&specimen.kind()) {
            let reason = if allowed.is_empty() {
                format!(
                    "setting '{setting}' does not support mimic specimens (got {} '{specimen}')",
                    specimen.kind()
                )
            } else {
                format!(
                    "setting '{setting}' cannot mimic {} '{specimen}' (expected {})",
                    specimen.kind(),
                    allowed.join(" or ")
                )
            };
            errors.push(reason);
        }
    }
    errors
}

fn check_mimic_compatibility(fields: &Fields) -> Result<(), FingerprintError> {
    for (setting, specimen) in mimic_entries(fields) {
        let allowed = mimic::takes(setting);
        if !allowed.contains(&specimen.kind()) {
            let reason = if allowed.is_empty() {
                format!(
                    "{setting} cannot mimic {} '{specimen}': this setting has no specimen table",
                    specimen.kind()
                )
            } else {
                format!(
                    "{setting} cannot mimic {} '{specimen}': expected {}",
                    specimen.kind(),
                    allowed.join(" or ")
                )
            };
            return Err(FingerprintError::Incoherent { setting, reason });
        }
    }
    Ok(())
}

fn resolve_rendering_outputs(
    fields: &mut Fields,
    mimics: &mut BTreeMap<&'static str, Specimen>,
    rendering: Rendering,
) {
    let specimen = Specimen::Rendering(rendering);
    let rec = rendering.recording();
    if (rec.webgl_vendor.is_some() || rec.webgl_renderer.is_some() || mimics.contains_key("webgl"))
        && !mimics.contains_key("webgl_output")
    {
        mimics.insert("webgl_output", specimen);
    }
    if rec.canvas_hash.is_some() {
        if fields.canvas_noise.is_none() {
            fields.canvas_noise = Some(super::super::CanvasNoise::Persistent);
        }
        mimics.insert("canvas", specimen);
    }
    if rec.audio_sum.is_some() {
        if fields.audio_noise.is_none() {
            fields.audio_noise = Some(super::super::AudioNoise::Persistent);
        }
        mimics.insert("audio", specimen);
    }
}

fn first_build_or_rendering(fields: &Fields) -> Option<Specimen> {
    [
        fields.user_agent.specimen(),
        fields.client_hints.specimen(),
        fields.app_version.specimen(),
        fields.vendor.specimen(),
        fields.product_sub.specimen(),
        fields.connection.specimen(),
        fields.platform.specimen(),
        fields.webgl.specimen(),
    ]
    .into_iter()
    .flatten()
    .find(|s| matches!(s, Specimen::Build(_) | Specimen::Rendering(_)))
}

fn first_machine(fields: &Fields) -> Option<Machine> {
    [
        fields.webgl.specimen(),
        fields.screen.specimen(),
        fields.hardware_concurrency.specimen(),
        fields.device_memory.specimen(),
        fields.max_touch_points.specimen(),
        fields.avail_screen.specimen(),
        fields.pixel_ratio.specimen(),
        fields.color_depth.specimen(),
        fields.media_devices.specimen(),
        fields.fonts.specimen(),
        fields.battery.specimen(),
        fields.speech_voices.specimen(),
        fields.bluetooth.specimen(),
        fields.platform.specimen(),
    ]
    .into_iter()
    .flatten()
    .find_map(|s| match s {
        Specimen::Machine(m) => Some(m),
        Specimen::Rendering(r) => Some(r.machine()),
        _ => None,
    })
}

/// Derives a deterministic seed from a [`RecordedRendering`](super::super::mimic::RecordedRendering)
/// using its `canvas_hash`, `audio_sum`, and `user_agent` (or `fallback_name`).
pub(super) fn seed_for_recording(
    rec: &super::super::mimic::RecordedRendering,
    fallback_name: &str,
) -> u64 {
    let combined = format!(
        "{}:{}:{}",
        rec.canvas_hash.as_deref().unwrap_or(""),
        rec.audio_sum.as_deref().unwrap_or(""),
        rec.user_agent.as_deref().unwrap_or(fallback_name)
    );
    fnv1a(combined.as_bytes())
}

fn first_rendering(fields: &Fields) -> Option<Rendering> {
    mimic_entries(fields).into_iter().find_map(|(_, specimen)| {
        let Specimen::Rendering(rendering) = specimen else {
            return None;
        };
        Some(rendering)
    })
}

/// Derives a deterministic seed from a `Rendering` specimen's recorded hashes when present.
pub(super) fn rendering_seed(fields: &Fields) -> Option<u64> {
    first_rendering(fields)
        .map(|rendering| seed_for_recording(rendering.recording(), rendering.name()))
}

/// Tracks whether the caller explicitly pinned persona OS or browser type.
#[derive(Clone, Copy, Debug)]
pub(super) struct PersonaHints {
    pub(super) browser_type_set: bool,
    pub(super) os_type_set: bool,
}

/// Infers `os_type`, `browser_brand`, `browser_type`, and `core_version` from any
/// mimicked specimen when those persona metadata fields were not explicitly set.
pub(super) fn infer_persona_from_mimics(fields: &mut Fields, hints: PersonaHints) {
    let build_or_rendering = first_build_or_rendering(fields);
    let machine = first_machine(fields);

    if !hints.os_type_set && fields.os_type.is_none() {
        let from_ua = fields.user_agent.as_str().and_then(os_of_user_agent);
        let from_specimen = build_or_rendering
            .map(|s| match s {
                Specimen::Build(b) => b.os(),
                Specimen::Rendering(r) => r.build().os(),
                _ => OsType::Windows,
            })
            .or_else(|| machine.map(Machine::os));
        fields.os_type = from_ua.or(from_specimen);
    }

    if let Some(specimen) = build_or_rendering {
        let (brand, core_major) = match specimen {
            Specimen::Build(b) => (b.brand(), b.core_major()),
            Specimen::Rendering(r) => {
                let rec = r.recording();
                let brand = if rec.provenance.browser.starts_with("Firefox/") {
                    BrowserBrand::Firefox
                } else if rec.provenance.browser.starts_with("Safari/") {
                    BrowserBrand::Safari
                } else if rec.provenance.browser.starts_with("Edge/") {
                    BrowserBrand::Edge
                } else if rec.provenance.browser.starts_with("Opera/") {
                    BrowserBrand::Opera
                } else if rec.provenance.browser.starts_with("Brave/") {
                    BrowserBrand::Brave
                } else if rec.provenance.browser.starts_with("Vivaldi/") {
                    BrowserBrand::Vivaldi
                } else {
                    r.build().brand()
                };
                (brand, r.build().core_major())
            }
            _ => (BrowserBrand::Chrome, None),
        };
        if fields.browser_brand.is_none() {
            fields.browser_brand = Some(brand);
        }
        if !hints.browser_type_set {
            fields.browser_type = brand.browser_type(fields.os());
        }
        if fields.core_version.is_none() {
            fields.core_version = core_major;
        }
    } else if let Some(m) = machine
        && m.os() == OsType::Ios
        && !hints.browser_type_set
        && fields.browser_brand.is_none()
    {
        fields.browser_brand = Some(BrowserBrand::Safari);
        fields.browser_type = BrowserType::MobileSafari;
    }
}

fn resolve_build_or_rendering_fields(
    fields: &mut Fields,
    mimics: &mut BTreeMap<&'static str, Specimen>,
    seed: u64,
    paired_machine: Option<Machine>,
) -> bool {
    let mut firefox_mimicked = false;

    if let Some(specimen) = fields.user_agent.specimen() {
        let ua = match specimen {
            Specimen::Build(b) => {
                if b.browser() == BrowserType::Firefox {
                    firefox_mimicked = true;
                }
                b.user_agent()
            }
            Specimen::Rendering(r) => {
                let rec = r.recording();
                if rec.provenance.browser.starts_with("Firefox/") {
                    firefox_mimicked = true;
                }
                rec.user_agent
                    .clone()
                    .unwrap_or_else(|| r.build().user_agent())
            }
            _ => String::new(),
        };
        mimics.insert("user_agent", specimen);
        fields.user_agent = Spoof::Value(ua);
    }

    if let Some(specimen) = fields.vendor.specimen() {
        let vendor = match specimen {
            Specimen::Build(b) => b.vendor(),
            Specimen::Rendering(r) => r.build().vendor(),
            _ => "",
        };
        mimics.insert("vendor", specimen);
        fields.vendor = Spoof::Value(vendor.to_owned());
    }

    if let Some(specimen) = fields.product_sub.specimen() {
        let product_sub = match specimen {
            Specimen::Build(b) => b.product_sub(),
            Specimen::Rendering(r) => r.build().product_sub(),
            _ => "20030107",
        };
        mimics.insert("product_sub", specimen);
        fields.product_sub = Spoof::Value(product_sub.to_owned());
    }

    if let Some(specimen) = fields.app_version.specimen() {
        let ua = match specimen {
            Specimen::Build(b) => b.user_agent(),
            Specimen::Rendering(r) => r
                .recording()
                .user_agent
                .clone()
                .unwrap_or_else(|| r.build().user_agent()),
            _ => String::new(),
        };
        mimics.insert("app_version", specimen);
        fields.app_version = Spoof::Value(ua.replacen("Mozilla/", "", 1));
    }

    if let Some(specimen) = fields.connection.specimen() {
        let resolved = match specimen {
            Specimen::Build(b) => randomize::connection_for_seed(b.browser(), b.os(), seed)
                .map_or(Spoof::Off, Spoof::Value),
            Specimen::Rendering(r) => {
                let rec = r.recording();
                if rec.provenance.browser.starts_with("Firefox/")
                    || rec.provenance.browser.starts_with("Safari/")
                {
                    Spoof::Off
                } else {
                    randomize::connection_for_seed(r.build().browser(), r.build().os(), seed)
                        .map_or(Spoof::Off, Spoof::Value)
                }
            }
            _ => Spoof::Off,
        };
        mimics.insert("connection", specimen);
        fields.connection = resolved;
    }

    if let Some(specimen) = fields.client_hints.specimen() {
        let resolved = match specimen {
            Specimen::Build(b) => {
                if b.browser() == BrowserType::Firefox {
                    firefox_mimicked = true;
                }
                b.client_hints(paired_machine)
                    .map_or(Spoof::Off, Spoof::Value)
            }
            Specimen::Rendering(r) => {
                let rec = r.recording();
                if rec.provenance.browser.starts_with("Firefox/") {
                    firefox_mimicked = true;
                    Spoof::Off
                } else if rec.provenance.browser.starts_with("Safari/") {
                    Spoof::Off
                } else {
                    r.build()
                        .client_hints(Some(r.machine()))
                        .map_or(Spoof::Off, Spoof::Value)
                }
            }
            _ => Spoof::Off,
        };
        mimics.insert("client_hints", specimen);
        fields.client_hints = resolved;
    }

    firefox_mimicked
}

fn machine_of(specimen: Specimen) -> Option<Machine> {
    match specimen {
        Specimen::Machine(m) => Some(m),
        Specimen::Rendering(r) => Some(r.machine()),
        _ => None,
    }
}

fn resolve_machine_fields(
    fields: &mut Fields,
    mimics: &mut BTreeMap<&'static str, Specimen>,
    seed: u64,
) {
    let browser_type = fields.browser_type;

    if let Some(specimen) = fields.platform.specimen() {
        let platform = match specimen {
            Specimen::Build(b) => b.os().platform().to_owned(),
            Specimen::Machine(m) => m.os().platform().to_owned(),
            Specimen::Rendering(r) => r
                .recording()
                .platform
                .clone()
                .unwrap_or_else(|| r.machine().os().platform().to_owned()),
            Specimen::Place(_) => String::new(),
        };
        mimics.insert("platform", specimen);
        fields.platform = Spoof::Value(platform);
    }

    if let Some(specimen) = fields.hardware_concurrency.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("hardware_concurrency", specimen);
        fields.hardware_concurrency = Spoof::Value(m.cores());
    }

    if let Some(specimen) = fields.device_memory.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("device_memory", specimen);
        fields.device_memory = if !browser_type.is_chromium() || m.os() == OsType::Ios {
            Spoof::Natural
        } else {
            m.device_memory().map_or(Spoof::Natural, Spoof::Value)
        };
    }

    if let Some(specimen) = fields.max_touch_points.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("max_touch_points", specimen);
        fields.max_touch_points = Spoof::Value(m.touch_points());
    }

    if let Some(specimen) = fields.screen.specimen()
        && let Some(m) = machine_of(specimen)
    {
        let screen = m.screen();
        mimics.insert("screen", specimen);
        fields.screen = Spoof::Value(ScreenSize::new(screen.width, screen.height));
    }

    if let Some(specimen) = fields.avail_screen.specimen()
        && let Some(m) = machine_of(specimen)
    {
        let machine_screen = m.screen();
        let (width, height) = fields
            .screen
            .value()
            .map_or((machine_screen.width, machine_screen.height), |s| {
                (s.width, s.height)
            });
        let lost = if m.os().is_mobile() {
            0
        } else {
            TASKBAR_HEIGHT
        };
        mimics.insert("avail_screen", specimen);
        fields.avail_screen = Spoof::Value(ScreenSize::new(width, height.saturating_sub(lost)));
    }

    if let Some(specimen) = fields.pixel_ratio.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("pixel_ratio", specimen);
        fields.pixel_ratio = Spoof::Value(m.screen().pixel_ratio);
    }

    if let Some(specimen) = fields.color_depth.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("color_depth", specimen);
        fields.color_depth = Spoof::Value(m.color_depth());
    }

    if let Some(specimen) = fields.webgl.specimen() {
        let gl = match specimen {
            Specimen::Machine(m) => m.webgl(),
            Specimen::Rendering(r) => {
                let mut gl = r.machine().webgl();
                let rec = r.recording();
                if let Some(vendor) = &rec.webgl_vendor {
                    gl.vendor = Some(vendor.clone());
                }
                if let Some(renderer) = &rec.webgl_renderer {
                    gl.renderer = Some(renderer.clone());
                }
                mimics.insert("webgl_output", specimen);
                gl
            }
            _ => return,
        };
        mimics.insert("webgl", specimen);
        fields.webgl = Spoof::Value(gl);
    }

    if let Some(specimen) = fields.media_devices.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("media_devices", specimen);
        fields.media_devices = Spoof::Value(randomize::media_devices_for_seed(m.os(), seed));
    }

    if let Some(specimen) = fields.fonts.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("fonts", specimen);
        fields.fonts = Spoof::Value(randomize::fonts_for_seed(m.os(), seed));
    }

    if let Some(specimen) = fields.battery.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("battery", specimen);
        fields.battery = randomize::battery_for_seed(browser_type, m.os(), seed)
            .map_or(Spoof::Off, Spoof::Value);
    }

    if let Some(specimen) = fields.speech_voices.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("speech_voices", specimen);
        fields.speech_voices = Spoof::Value(randomize::speech_voices_for(m.os()));
    }

    if let Some(specimen) = fields.bluetooth.specimen()
        && let Some(m) = machine_of(specimen)
    {
        mimics.insert("bluetooth", specimen);
        fields.bluetooth = randomize::bluetooth_for_seed(browser_type, m.os(), seed)
            .map_or(Spoof::Off, Spoof::Value);
    }
}

fn resolve_place_fields(
    fields: &mut Fields,
    mimics: &mut BTreeMap<&'static str, Specimen>,
    seed: u64,
) {
    if let Some(specimen) = fields.locale.specimen()
        && let Specimen::Place(p) = specimen
    {
        mimics.insert("locale", specimen);
        fields.locale = Spoof::Value(p.region().tag.to_owned());
    }

    if let Some(specimen) = fields.languages.specimen()
        && let Specimen::Place(p) = specimen
    {
        mimics.insert("languages", specimen);
        fields.languages = Spoof::Value(p.region().languages.join(","));
    }

    if let Some(specimen) = fields.accept_languages.specimen()
        && let Specimen::Place(p) = specimen
    {
        mimics.insert("accept_languages", specimen);
        fields.accept_languages = Spoof::Value(p.region().accept_language());
    }

    if let Some(specimen) = fields.timezone.specimen()
        && let Specimen::Place(p) = specimen
    {
        mimics.insert("timezone", specimen);
        fields.timezone = Spoof::Value(p.region().timezone.to_owned());
    }

    if let Some(specimen) = fields.geolocation.specimen()
        && let Specimen::Place(p) = specimen
    {
        let mut rng = Rng::new(seed ^ PLACE_GEO_SALT);
        let pos = p.region().position(&mut rng);
        mimics.insert("geolocation", specimen);
        fields.geolocation =
            Spoof::Value(Geolocation::new(pos.latitude, pos.longitude).accuracy(pos.accuracy));
    }
}

/// Validates and materializes all [`Spoof::Mimic`] fields on `fields`, recording each
/// resolved specimen in `mimics`.
pub(super) fn resolve_mimics_in_fields(
    fields: &mut Fields,
    mimics: &mut BTreeMap<&'static str, Specimen>,
    seed: u64,
    hints: PersonaHints,
) -> Result<(), FingerprintError> {
    check_mimic_compatibility(fields)?;
    infer_persona_from_mimics(fields, hints);

    let paired_machine = first_machine(fields);
    let rendering = first_rendering(fields);
    let firefox_mimicked = resolve_build_or_rendering_fields(fields, mimics, seed, paired_machine);
    resolve_machine_fields(fields, mimics, seed);
    resolve_place_fields(fields, mimics, seed);
    if let Some(rendering) = rendering {
        resolve_rendering_outputs(fields, mimics, rendering);
    }

    let os = fields.os();
    if firefox_mimicked && fields.browser_type == BrowserType::Firefox {
        if fields.oscpu.is_natural()
            && let Some(oscpu) = randomize::gecko_oscpu(os)
        {
            fields.oscpu = Spoof::Value(oscpu.to_owned());
        }
        if fields.build_id.is_natural() && os != OsType::Ios {
            fields.build_id = Spoof::Value(randomize::gecko_build_id().to_owned());
        }
    }
    Ok(())
}

/// Populates OS-derived defaults (`media_features`, `storage_quota`) for machine and
/// rendering specimens when building via [`super::Fingerprint::from_specimen`].
pub(super) fn apply_specimen_extras(fields: &mut Fields, specimen: Specimen) {
    let os = match specimen {
        Specimen::Machine(m) => m.os(),
        Specimen::Rendering(r) => r.machine().os(),
        Specimen::Build(_) | Specimen::Place(_) => return,
    };
    fields.media_features = Spoof::Value(randomize::media_features_for(os));
    fields.storage_quota = Spoof::Value(randomize::storage_quota_for(os));
}

/// Applies all specimen-applicable [`Spoof::Mimic`] states onto `fields` for `FingerprintBuilder::mimic`.
pub(super) fn apply_specimen_mimic(fields: &mut Fields, specimen: Specimen) {
    let spoof_str = Spoof::Mimic(specimen);
    match specimen {
        Specimen::Build(_) => {
            fields.user_agent = spoof_str.clone();
            fields.platform = spoof_str.clone();
            fields.vendor = spoof_str.clone();
            fields.product_sub = spoof_str.clone();
            fields.app_version = spoof_str;
            fields.connection = Spoof::Mimic(specimen);
            fields.client_hints = Spoof::Mimic(specimen);
        }
        Specimen::Machine(_) => {
            fields.platform = spoof_str;
            fields.hardware_concurrency = Spoof::Mimic(specimen);
            fields.device_memory = Spoof::Mimic(specimen);
            fields.max_touch_points = Spoof::Mimic(specimen);
            fields.screen = Spoof::Mimic(specimen);
            fields.avail_screen = Spoof::Mimic(specimen);
            fields.pixel_ratio = Spoof::Mimic(specimen);
            fields.color_depth = Spoof::Mimic(specimen);
            fields.webgl = Spoof::Mimic(specimen);
            fields.media_devices = Spoof::Mimic(specimen);
            fields.fonts = Spoof::Mimic(specimen);
            fields.battery = Spoof::Mimic(specimen);
            fields.speech_voices = Spoof::Mimic(specimen);
            fields.bluetooth = Spoof::Mimic(specimen);
        }
        Specimen::Place(_) => {
            fields.locale = spoof_str.clone();
            fields.languages = spoof_str.clone();
            fields.accept_languages = spoof_str.clone();
            fields.timezone = spoof_str;
            fields.geolocation = Spoof::Mimic(specimen);
        }
        Specimen::Rendering(_) => {
            apply_specimen_mimic_rendering(fields, specimen);
        }
    }
}

fn apply_specimen_mimic_rendering(fields: &mut Fields, specimen: Specimen) {
    let spoof_str = Spoof::Mimic(specimen);
    fields.user_agent = spoof_str.clone();
    fields.platform = spoof_str.clone();
    fields.hardware_concurrency = Spoof::Mimic(specimen);
    fields.device_memory = Spoof::Mimic(specimen);
    fields.max_touch_points = Spoof::Mimic(specimen);
    fields.vendor = spoof_str.clone();
    fields.product_sub = spoof_str.clone();
    fields.app_version = spoof_str;
    fields.screen = Spoof::Mimic(specimen);
    fields.avail_screen = Spoof::Mimic(specimen);
    fields.pixel_ratio = Spoof::Mimic(specimen);
    fields.color_depth = Spoof::Mimic(specimen);
    fields.webgl = Spoof::Mimic(specimen);
    fields.media_devices = Spoof::Mimic(specimen);
    fields.fonts = Spoof::Mimic(specimen);
    fields.battery = Spoof::Mimic(specimen);
    fields.connection = Spoof::Mimic(specimen);
    fields.speech_voices = Spoof::Mimic(specimen);
    fields.bluetooth = Spoof::Mimic(specimen);
    fields.client_hints = Spoof::Mimic(specimen);
}
