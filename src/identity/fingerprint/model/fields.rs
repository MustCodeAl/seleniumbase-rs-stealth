use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::super::{
    AudioNoise, BatteryProfile, BrowserBrand, BrowserType, CanvasNoise, ClientHints,
    ConnectionProfile, FingerprintError, Geolocation, HumanizeConfig, KeyboardLayout, MediaDevices,
    MediaFeatures, OsType, ProxyConfig, ScreenSize, SpeechVoice, Spoof, StealthPolicy,
    TASKBAR_HEIGHT, WebGl, WebRtcAddresses, WebRtcPolicy, catalog, chrome_major_of, fnv1a,
    languages_for_locale, randomize,
};

/// What a stable noise seed is derived from when nothing gives one.
pub(super) const DEFAULT_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

fn deserialize_languages_spoof<'de, D>(deserializer: D) -> Result<Spoof<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireLang {
        Spoof(Spoof<String>),
        List(Vec<String>),
    }

    match WireLang::deserialize(deserializer)? {
        WireLang::Spoof(spoof) => Ok(spoof),
        WireLang::List(list) => Ok(Spoof::Value(list.join(","))),
    }
}

/// The data of a [`Fingerprint`]: one field per setting.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub(in crate::identity::fingerprint) struct Fields {
    /// The browser the identity claims to be. `chromium` by default.
    pub(super) browser_type: BrowserType,
    /// Optional explicit browser brand within an engine family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) browser_brand: Option<BrowserBrand>,
    /// The operating system the identity claims. Taken from the user agent when
    /// the file does not say, and Windows when that names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) os_type: Option<OsType>,
    /// The Chromium major version the identity claims, such as 155.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) core_version: Option<u32>,
    /// The seed of the random draws and of the canvas and audio noise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) seed: Option<u64>,

    /// `navigator.userAgent` and the `User-Agent` header.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) user_agent: Spoof<String>,
    /// `navigator.platform`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) platform: Spoof<String>,
    /// `navigator.hardwareConcurrency`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) hardware_concurrency: Spoof<u32>,
    /// `navigator.deviceMemory`, in gigabytes.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) device_memory: Spoof<f64>,
    /// `navigator.maxTouchPoints`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) max_touch_points: Spoof<u32>,
    /// `navigator.vendor`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) vendor: Spoof<String>,
    /// `navigator.oscpu` (Firefox persona).
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) oscpu: Spoof<String>,
    /// `navigator.productSub`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) product_sub: Spoof<String>,
    /// `navigator.buildID` (Firefox persona).
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) build_id: Spoof<String>,
    /// `navigator.appVersion`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) app_version: Spoof<String>,
    /// `navigator.globalPrivacyControl` (`true` sends GPC, `false` disables it).
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) global_privacy_control: Spoof<bool>,
    /// `navigator.doNotTrack` (`"1"`, `"0"`, or `"unspecified"`).
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) do_not_track: Spoof<String>,

    /// `navigator.language`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) locale: Spoof<String>,
    /// `navigator.languages`, comma-separated; quality values are ignored.
    #[serde(
        default,
        deserialize_with = "deserialize_languages_spoof",
        skip_serializing_if = "Spoof::is_natural"
    )]
    pub(super) languages: Spoof<String>,
    /// The `Accept-Language` header.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) accept_languages: Spoof<String>,
    /// The IANA time zone, such as `Europe/Berlin`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) timezone: Spoof<String>,
    /// The layout `navigator.keyboard.getLayoutMap()` reports.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) keyboard_layout: Spoof<KeyboardLayout>,

    /// `screen.width` and `screen.height`, in CSS pixels.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) screen: Spoof<ScreenSize>,
    /// `screen.availWidth` and `screen.availHeight`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) avail_screen: Spoof<ScreenSize>,
    /// `window.devicePixelRatio`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) pixel_ratio: Spoof<f64>,
    /// `screen.colorDepth`.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) color_depth: Spoof<u32>,
    /// The display's colour gamut and the user's preferences, as `matchMedia`
    /// and `@media` report them.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) media_features: Spoof<MediaFeatures>,

    /// The unmasked WebGL vendor and renderer.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) webgl: Spoof<WebGl>,
    /// What `enumerateDevices()` lists. `off` lists none.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) media_devices: Spoof<MediaDevices>,
    /// The position `navigator.geolocation` reports. `off` denies the request.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) geolocation: Spoof<Geolocation>,
    /// The installed fonts.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) fonts: Spoof<Vec<String>>,
    /// The proxy the browser is launched with. May hold a login.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) proxy: Spoof<ProxyConfig>,
    /// The addresses WebRTC reports. `off` makes WebRTC unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) webrtc: Spoof<WebRtcAddresses>,
    /// The Battery Status API. `off` makes it unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) battery: Spoof<BatteryProfile>,
    /// The Network Information API. `off` makes it unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) connection: Spoof<ConnectionProfile>,
    /// The quota `navigator.storage.estimate()` reports, in bytes.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) storage_quota: Spoof<u64>,

    /// `speechSynthesis.getVoices()`. `off` lists none.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) speech_voices: Spoof<Vec<SpeechVoice>>,
    /// Web Bluetooth: `true` has an adapter, `false` has none, `off` makes the API
    /// unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) bluetooth: Spoof<bool>,
    /// User-Agent Client Hints (`navigator.userAgentData`). `off` makes them
    /// unavailable.
    #[serde(skip_serializing_if = "Spoof::is_natural")]
    pub(super) client_hints: Spoof<ClientHints>,

    /// How the claims are delivered and which protections run beside them.
    pub(super) policy: StealthPolicy,
    /// Humanized input timing.
    pub(super) humanize: HumanizeConfig,
    /// Whether `localStorage` is kept between sessions of the profile.
    pub(super) local_storage: bool,
    /// Whether service workers are kept between sessions of the profile.
    pub(super) save_service_worker: bool,
    /// The URLs the profile opens at start.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) custom_start_urls: Vec<String>,
    /// Extra browser command-line parameters.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub(super) cmd_params: HashMap<String, String>,

    /// Direct WebGL vendor string (`webgl_vendor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) webgl_vendor: Option<String>,
    /// Direct WebGL renderer string (`webgl_renderer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) webgl_renderer: Option<String>,
    /// Canvas noise policy (`canvas_noise`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) canvas_noise: Option<CanvasNoise>,
    /// Audio noise policy (`audio_noise`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) audio_noise: Option<AudioNoise>,
    /// WebRTC IP handling policy (`webrtc_policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) webrtc_policy: Option<WebRtcPolicy>,
    /// Web Audio sample rate in Hz (`audio_sample_rate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) audio_sample_rate: Option<u32>,
}

impl Default for Fields {
    fn default() -> Self {
        Self {
            browser_type: BrowserType::default(),
            browser_brand: None,
            os_type: None,
            core_version: None,
            seed: None,
            user_agent: Spoof::Natural,
            platform: Spoof::Natural,
            hardware_concurrency: Spoof::Natural,
            device_memory: Spoof::Natural,
            max_touch_points: Spoof::Natural,
            vendor: Spoof::Natural,
            oscpu: Spoof::Natural,
            product_sub: Spoof::Natural,
            build_id: Spoof::Natural,
            app_version: Spoof::Natural,
            global_privacy_control: Spoof::Natural,
            do_not_track: Spoof::Natural,
            locale: Spoof::Natural,
            languages: Spoof::Natural,
            accept_languages: Spoof::Natural,
            timezone: Spoof::Natural,
            keyboard_layout: Spoof::Natural,

            screen: Spoof::Natural,
            avail_screen: Spoof::Natural,
            pixel_ratio: Spoof::Natural,
            color_depth: Spoof::Natural,
            media_features: Spoof::Natural,

            webgl: Spoof::Natural,
            media_devices: Spoof::Natural,
            geolocation: Spoof::Natural,
            fonts: Spoof::Natural,
            proxy: Spoof::Natural,
            webrtc: Spoof::Natural,
            battery: Spoof::Natural,
            connection: Spoof::Natural,
            storage_quota: Spoof::Natural,

            speech_voices: Spoof::Natural,
            bluetooth: Spoof::Natural,
            client_hints: Spoof::Natural,
            policy: StealthPolicy::default(),
            humanize: HumanizeConfig::default(),
            local_storage: false,
            save_service_worker: false,
            custom_start_urls: Vec::new(),
            cmd_params: HashMap::new(),
            webgl_vendor: None,
            webgl_renderer: None,
            canvas_noise: None,
            audio_noise: None,
            webrtc_policy: None,
            audio_sample_rate: None,
        }
    }
}

impl Fields {
    /// The operating-system persona; Windows while none is set.
    pub(super) const fn os(&self) -> OsType {
        match self.os_type {
            Some(os) => os,
            None => OsType::Windows,
        }
    }
}

pub(super) fn infer_browser_brand(
    browser_type: BrowserType,
    ua: Option<&str>,
    hints: Option<&ClientHints>,
) -> BrowserBrand {
    super::ua::UserAgentInfo::infer_brand(
        browser_type,
        ua,
        hints.map_or(&[], |ch| ch.brands.as_slice()),
    )
}

/// Refuses an `Off` for a setting that has no off state.
pub(super) fn refuse_useless_off(fields: &Fields) -> Result<(), FingerprintError> {
    let off = [
        ("user_agent", fields.user_agent.is_off()),
        ("platform", fields.platform.is_off()),
        ("hardware_concurrency", fields.hardware_concurrency.is_off()),
        ("device_memory", fields.device_memory.is_off()),
        ("max_touch_points", fields.max_touch_points.is_off()),
        ("vendor", fields.vendor.is_off()),
        ("oscpu", fields.oscpu.is_off()),
        ("product_sub", fields.product_sub.is_off()),
        ("build_id", fields.build_id.is_off()),
        ("app_version", fields.app_version.is_off()),
        (
            "global_privacy_control",
            fields.global_privacy_control.is_off(),
        ),
        ("do_not_track", fields.do_not_track.is_off()),
        ("locale", fields.locale.is_off()),
        ("languages", fields.languages.is_off()),
        ("accept_languages", fields.accept_languages.is_off()),
        ("timezone", fields.timezone.is_off()),
        ("keyboard_layout", fields.keyboard_layout.is_off()),
        ("screen", fields.screen.is_off()),
        ("avail_screen", fields.avail_screen.is_off()),
        ("pixel_ratio", fields.pixel_ratio.is_off()),
        ("color_depth", fields.color_depth.is_off()),
        ("media_features", fields.media_features.is_off()),
        ("webgl", fields.webgl.is_off()),
        ("fonts", fields.fonts.is_off()),
        ("storage_quota", fields.storage_quota.is_off()),
        ("proxy", fields.proxy.is_off()),
    ];
    match off.iter().find(|(_, is_off)| *is_off) {
        Some((setting, _)) => Err(FingerprintError::OffNotAvailable { setting }),
        None => Ok(()),
    }
}

/// Whether any setting asks to be drawn at random.
pub(super) fn has_random(fields: &Fields) -> bool {
    [
        fields.user_agent.is_random(),
        fields.platform.is_random(),
        fields.hardware_concurrency.is_random(),
        fields.device_memory.is_random(),
        fields.max_touch_points.is_random(),
        fields.vendor.is_random(),
        fields.oscpu.is_random(),
        fields.product_sub.is_random(),
        fields.build_id.is_random(),
        fields.app_version.is_random(),
        fields.global_privacy_control.is_random(),
        fields.do_not_track.is_random(),
        fields.locale.is_random(),
        fields.languages.is_random(),
        fields.accept_languages.is_random(),
        fields.timezone.is_random(),
        fields.keyboard_layout.is_random(),
        fields.screen.is_random(),
        fields.avail_screen.is_random(),
        fields.pixel_ratio.is_random(),
        fields.color_depth.is_random(),
        fields.media_features.is_random(),
        fields.webgl.is_random(),
        fields.media_devices.is_random(),
        fields.geolocation.is_random(),
        fields.fonts.is_random(),
        fields.proxy.is_random(),
        fields.webrtc.is_random(),
        fields.battery.is_random(),
        fields.connection.is_random(),
        fields.storage_quota.is_random(),
        fields.speech_voices.is_random(),
        fields.bluetooth.is_random(),
        fields.client_hints.is_random(),
    ]
    .contains(&true)
}

/// A noise seed derived from the user agent, so a persona that draws nothing at
/// random gets the same noise on every launch.
pub(super) fn stable_seed(fields: &Fields) -> u64 {
    fields
        .user_agent
        .as_str()
        .map_or(DEFAULT_SEED, |ua| fnv1a(ua.as_bytes()))
}

/// Whether `browser_type` was explicitly set by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BrowserTypeOrigin {
    Explicit,
    Inferred,
}

/// Replaces every `Random` setting with the value of one seeded draw.
pub(super) fn draw_random(
    fields: &mut Fields,
    browser_type_origin: BrowserTypeOrigin,
) -> Result<(), FingerprintError> {
    reject_random_unsupported_fields(fields)?;

    let seed = fields.seed.unwrap_or(DEFAULT_SEED);
    let os = fields.os();
    let anchor = resolve_place_anchor(fields);

    let ua = fields.user_agent.as_str().map(str::to_owned);
    let forced_major = fields
        .core_version
        .or_else(|| ua.as_deref().and_then(chrome_major_of));
    let pins = randomize::Pins {
        major: forced_major,
        brand: fields.browser_brand,
        place: anchor.as_ref().and_then(|(place, _)| *place),
        ..randomize::Pins::default()
    };
    let draw = randomize::draw(os, seed, &pins);

    apply_drawn_identity_fields(fields, &draw, os, browser_type_origin)?;
    apply_drawn_locale_and_location(fields, &draw, anchor.as_ref())?;
    apply_drawn_display_and_media(fields, &draw, os, forced_major, ua.as_deref());
    apply_drawn_device_apis(fields, &draw, os);
    Ok(())
}

/// Draws a complete randomized persona directly into `fields` without fallible user-input checks.
pub(super) fn draw_randomized_fields(fields: &mut Fields, os: OsType, seed: u64) {
    let forced_major = fields.core_version;
    let pins = randomize::Pins {
        major: forced_major,
        brand: fields.browser_brand,
        ..randomize::Pins::default()
    };
    let draw = randomize::draw(os, seed, &pins);
    apply_drawn_core_identity_fields(fields, &draw, os, BrowserTypeOrigin::Inferred);
    apply_drawn_locale_and_location_unchecked(fields, &draw);
    apply_drawn_display_and_media(fields, &draw, os, forced_major, None);
    apply_drawn_device_apis(fields, &draw, os);
}

fn reject_random_unsupported_fields(fields: &Fields) -> Result<(), FingerprintError> {
    for (setting, random) in [
        ("proxy", fields.proxy.is_random()),
        ("oscpu", fields.oscpu.is_random()),
        ("build_id", fields.build_id.is_random()),
        ("do_not_track", fields.do_not_track.is_random()),
    ] {
        if random {
            return Err(FingerprintError::NoRandomValue { setting });
        }
    }
    Ok(())
}

fn resolve_place_anchor(fields: &Fields) -> Option<(Option<&'static catalog::RegionRow>, String)> {
    match (fields.timezone.as_str(), fields.locale.as_str()) {
        (Some(zone), _) => Some((
            catalog::region_of_timezone(zone),
            format!("time zone '{zone}'"),
        )),
        (None, Some(locale)) => {
            Some((catalog::region_by_tag(locale), format!("locale '{locale}'")))
        }
        (None, None) => None,
    }
}

fn ensure_known_place(
    anchor: Option<&(Option<&'static catalog::RegionRow>, String)>,
    setting: &'static str,
) -> Result<(), FingerprintError> {
    if let Some((None, what)) = anchor {
        return Err(FingerprintError::Incoherent {
            setting,
            reason: format!(
                "the {what} is not in the table of places, so nothing can be drawn to agree with it"
            ),
        });
    }
    Ok(())
}

fn apply_drawn_core_identity_fields(
    fields: &mut Fields,
    draw: &randomize::Draw,
    os: OsType,
    browser_type_origin: BrowserTypeOrigin,
) {
    let profile = &draw.profile;
    if fields.user_agent.is_random() {
        fields.user_agent = Spoof::Value(profile.user_agent.clone());
        if browser_type_origin == BrowserTypeOrigin::Inferred {
            fields.browser_type = profile.browser_type;
        }
        if fields.core_version.is_none() {
            fields.core_version = profile.core_version;
        }
    }
    if fields.platform.is_random() {
        let platform = if profile.browser_type.is_gecko() && os == OsType::Android {
            randomize::gecko_oscpu(os).unwrap_or_else(|| os.platform())
        } else {
            os.platform()
        };
        fields.platform = Spoof::Value(platform.to_owned());
    }
    if fields.hardware_concurrency.is_random() {
        fields.hardware_concurrency = Spoof::Value(profile.cores);
    }
    if fields.device_memory.is_random() {
        // Safari has no `navigator.deviceMemory`, so there is nothing to claim.
        fields.device_memory = profile.memory_gb.map_or(Spoof::Natural, Spoof::Value);
    }
    if fields.max_touch_points.is_random() {
        fields.max_touch_points = Spoof::Value(profile.touch_points);
    }
    if fields.vendor.is_random() {
        fields.vendor = Spoof::Value(profile.vendor.to_owned());
    }
    if fields.product_sub.is_random() {
        let product_sub = if profile.browser_type == BrowserType::Firefox {
            "20100101"
        } else {
            "20030107"
        };
        fields.product_sub = Spoof::Value(product_sub.to_owned());
    }
    if profile.browser_type == BrowserType::Firefox {
        if fields.oscpu.is_natural()
            && let Some(oscpu) = randomize::gecko_oscpu(os)
        {
            fields.oscpu = Spoof::Value(oscpu.to_owned());
        }
        if fields.build_id.is_natural() && os != OsType::Ios {
            fields.build_id = Spoof::Value(randomize::gecko_build_id().to_owned());
        }
    }
}

fn apply_drawn_identity_fields(
    fields: &mut Fields,
    draw: &randomize::Draw,
    os: OsType,
    browser_type_origin: BrowserTypeOrigin,
) -> Result<(), FingerprintError> {
    apply_drawn_core_identity_fields(fields, draw, os, browser_type_origin);
    if fields.app_version.is_random() {
        let source = fields.user_agent.as_str().map(str::to_owned).ok_or_else(|| {
            FingerprintError::Incoherent {
                setting: "app_version",
                reason: "it is the user agent without its Mozilla/ prefix, and the user agent is not set"
                    .to_owned(),
            }
        })?;
        fields.app_version = Spoof::Value(source.replacen("Mozilla/", "", 1));
    }
    Ok(())
}

fn apply_drawn_locale_and_location_unchecked(fields: &mut Fields, draw: &randomize::Draw) {
    if fields.locale.is_random() {
        fields.locale = Spoof::Value(draw.region.tag.to_owned());
    }
    let languages = match fields.locale.as_str() {
        Some(locale) => catalog::region_by_tag(locale).map_or_else(
            || languages_for_locale(locale),
            catalog::RegionRow::accept_language,
        ),
        None => draw.region.accept_language(),
    };
    if fields.languages.is_random() {
        fields.languages = Spoof::Value(languages.clone());
    }
    if fields.accept_languages.is_random() {
        fields.accept_languages = Spoof::Value(languages);
    }
    if fields.timezone.is_random() {
        fields.timezone = Spoof::Value(draw.region.timezone.to_owned());
    }
    if fields.keyboard_layout.is_random() {
        let locale = fields.locale.as_str().unwrap_or(draw.region.tag);
        fields.keyboard_layout =
            KeyboardLayout::for_locale(locale).map_or(Spoof::Natural, Spoof::Value);
    }
    if fields.geolocation.is_random() {
        fields.geolocation = Spoof::Value(
            Geolocation::new(draw.position.latitude, draw.position.longitude)
                .accuracy(draw.position.accuracy),
        );
    }
}

fn apply_drawn_locale_and_location(
    fields: &mut Fields,
    draw: &randomize::Draw,
    anchor: Option<&(Option<&'static catalog::RegionRow>, String)>,
) -> Result<(), FingerprintError> {
    if fields.locale.is_random() {
        ensure_known_place(anchor, "locale")?;
    } else if fields.locale.as_str().is_none()
        && (fields.languages.is_random() || fields.accept_languages.is_random())
    {
        ensure_known_place(anchor, "languages")?;
    }
    if fields.timezone.is_random() {
        ensure_known_place(anchor, "timezone")?;
    }
    if fields.geolocation.is_random() {
        ensure_known_place(anchor, "geolocation")?;
    }
    apply_drawn_locale_and_location_unchecked(fields, draw);
    Ok(())
}

fn apply_drawn_display_and_media(
    fields: &mut Fields,
    draw: &randomize::Draw,
    os: OsType,
    forced_major: Option<u32>,
    ua: Option<&str>,
) {
    let profile = &draw.profile;
    if fields.screen.is_random() {
        fields.screen = Spoof::Value(ScreenSize::new(profile.screen.width, profile.screen.height));
    }
    if fields.avail_screen.is_random() {
        let (width, height) = fields
            .screen
            .value()
            .map_or((profile.screen.width, profile.screen.height), |size| {
                (size.width, size.height)
            });
        let lost = if os.is_mobile() { 0 } else { TASKBAR_HEIGHT };
        fields.avail_screen = Spoof::Value(ScreenSize::new(width, height.saturating_sub(lost)));
    }
    if fields.pixel_ratio.is_random() {
        fields.pixel_ratio = Spoof::Value(profile.screen.pixel_ratio);
    }
    if fields.color_depth.is_random() {
        fields.color_depth = Spoof::Value(profile.color_depth);
    }
    if fields.media_features.is_random() {
        fields.media_features = Spoof::Value(draw.media_features());
    }
    if fields.webgl.is_random() {
        fields.webgl = Spoof::Value(profile.graphics.clone());
    }
    if fields.client_hints.is_random() {
        let merge_brand = |base: &ClientHints, brand: ClientHints| ClientHints {
            brands: brand.brands,
            full_version_list: brand.full_version_list,
            ua_full_version: brand.ua_full_version,
            ..base.clone()
        };
        let ua_brand = ua.and_then(|text| super::ua::UserAgentInfo::parse(text).brand);
        let hints = match (&profile.client_hints, forced_major, ua_brand) {
            (Some(base), Some(major), Some(BrowserBrand::Edge)) => {
                Some(merge_brand(base, randomize::edge_hints(major)))
            }
            (Some(base), Some(major), Some(BrowserBrand::Opera)) => Some(merge_brand(
                base,
                randomize::opera_hints(major, randomize::PRESET_OPERA_MAJOR),
            )),
            (Some(base), Some(major), Some(BrowserBrand::Vivaldi)) => {
                Some(merge_brand(base, randomize::vivaldi_hints(major)))
            }
            (Some(base), Some(major), _) if fields.browser_brand == Some(BrowserBrand::Brave) => {
                Some(merge_brand(base, randomize::brave_hints(major)))
            }
            (Some(base), Some(major), _) if fields.browser_brand == Some(BrowserBrand::Vivaldi) => {
                Some(merge_brand(base, randomize::vivaldi_hints(major)))
            }
            (hints, ..) => hints.clone(),
        };
        fields.client_hints = hints.map_or(Spoof::Off, Spoof::Value);
    }
}

fn apply_drawn_device_apis(fields: &mut Fields, draw: &randomize::Draw, os: OsType) {
    if fields.fonts.is_random() {
        fields.fonts = Spoof::Value(draw.fonts());
    }
    if fields.media_devices.is_random() {
        fields.media_devices = Spoof::Value(draw.media_devices());
    }
    if fields.webrtc.is_random() {
        fields.webrtc = Spoof::Value(draw.webrtc());
    }
    if fields.battery.is_random() {
        fields.battery = draw.battery().map_or(Spoof::Off, Spoof::Value);
    }
    if fields.connection.is_random() {
        fields.connection = draw.connection().map_or(Spoof::Off, Spoof::Value);
    }
    if fields.storage_quota.is_random() {
        fields.storage_quota = Spoof::Value(draw.storage_quota());
    }
    if fields.speech_voices.is_random() {
        fields.speech_voices = Spoof::Value(draw.speech_voices());
    }
    if fields.bluetooth.is_random() {
        fields.bluetooth = draw.bluetooth().map_or(Spoof::Off, Spoof::Value);
    }
    if fields.global_privacy_control.is_random() {
        let brand = fields.browser_brand.unwrap_or_else(|| {
            infer_browser_brand(
                fields.browser_type,
                fields.user_agent.as_str(),
                fields.client_hints.value(),
            )
        });
        fields.global_privacy_control = Spoof::Value(draw.global_privacy_control(brand));
    }
    if fields.audio_sample_rate.is_none() {
        fields.audio_sample_rate = Some(catalog::audio_sample_rate_for(os));
    }
}

pub(super) fn demote_random_fields(fields: &mut Fields) {
    fn demote<T>(setting: &mut Spoof<T>) {
        if setting.is_random() {
            *setting = Spoof::Natural;
        }
    }
    demote(&mut fields.user_agent);
    demote(&mut fields.platform);
    demote(&mut fields.hardware_concurrency);
    demote(&mut fields.device_memory);
    demote(&mut fields.max_touch_points);
    demote(&mut fields.vendor);
    demote(&mut fields.oscpu);
    demote(&mut fields.product_sub);
    demote(&mut fields.build_id);
    demote(&mut fields.app_version);
    demote(&mut fields.global_privacy_control);
    demote(&mut fields.locale);
    demote(&mut fields.languages);
    demote(&mut fields.accept_languages);
    demote(&mut fields.timezone);
    demote(&mut fields.keyboard_layout);
    demote(&mut fields.screen);
    demote(&mut fields.avail_screen);
    demote(&mut fields.pixel_ratio);
    demote(&mut fields.color_depth);
    demote(&mut fields.media_features);
    demote(&mut fields.webgl);
    demote(&mut fields.media_devices);
    demote(&mut fields.geolocation);
    demote(&mut fields.fonts);
    demote(&mut fields.proxy);
    demote(&mut fields.webrtc);
    demote(&mut fields.battery);
    demote(&mut fields.connection);
    demote(&mut fields.storage_quota);
    demote(&mut fields.speech_voices);
    demote(&mut fields.bluetooth);
    demote(&mut fields.client_hints);
}
