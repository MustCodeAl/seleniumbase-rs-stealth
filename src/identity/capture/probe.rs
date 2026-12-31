use serde_json::{Map, Value, json};

use super::super::fingerprint::settings::{DynamicRange, HoverType, PointerType};
use super::super::fingerprint::spoof::Spoof;
use super::super::fingerprint::{
    BatteryProfile, BrowserType, ClientHints, ColorGamut, ColorScheme, ConnectionProfile, Contrast,
    FingerprintBuilder, KeyboardLayout, MediaDevices, MediaFeatures, ScreenSize, SpeechVoice,
    WebGl,
};
pub(super) use super::raw::RawProbe;
use super::raw::{
    Reading, brands, browser_type_of, chromium_accept_language, non_empty, positive, token_version,
    whole,
};

pub(super) struct ProbeMapper<'a>(&'a mut RawProbe);

impl<'a> ProbeMapper<'a> {
    pub(super) fn new(probe: &'a mut RawProbe) -> Self {
        Self(probe)
    }

    fn map_navigator_and_locale(&self, mut builder: FingerprintBuilder) -> FingerprintBuilder {
        let nav = &self.0.navigator;
        let user_agent = non_empty(&nav.user_agent);
        if let Some(user_agent) = user_agent {
            builder = builder
                .user_agent(user_agent)
                .browser_type(browser_type_of(user_agent));
            if let Some(major) = token_version(user_agent, "Chrome/")
                .and_then(|version| version.split('.').next())
                .and_then(|major| major.parse::<u32>().ok())
            {
                builder = builder.core_version(major);
            }
        }
        if let Some(platform) = non_empty(&nav.platform) {
            builder = builder.platform(platform);
        }
        if let Some(cores) = whole(nav.hardware_concurrency).filter(|n| *n > 0) {
            builder = builder.hardware_concurrency(cores);
        }
        if let Some(memory) = positive(nav.device_memory) {
            builder = builder.device_memory(memory);
        }
        if let Some(points) = whole(nav.max_touch_points) {
            builder = builder.max_touch_points(points);
        }
        // An empty vendor is Firefox's own answer, so it is a value.
        if let Some(vendor) = &nav.vendor {
            builder = builder.vendor(vendor.as_str());
        }
        if let Some(text) = non_empty(&nav.oscpu) {
            builder = builder.oscpu(text);
        }
        if let Some(text) = non_empty(&nav.product_sub) {
            builder = builder.product_sub(text);
        }
        if let Some(text) = non_empty(&nav.build_id) {
            builder = builder.build_id(text);
        }
        if let Some(text) = non_empty(&nav.app_version) {
            builder = builder.app_version(text);
        }
        if let Some(locale) = non_empty(&nav.language) {
            builder = builder.locale(locale);
        }
        let languages: Vec<&str> = nav
            .languages
            .iter()
            .flatten()
            .map(String::as_str)
            .filter(|tag| !tag.is_empty())
            .collect();
        if !languages.is_empty() {
            builder = builder.languages(languages.join(","));
            // Derived here because pages cannot read Accept-Language directly
            // and omitting it causes the UA override to send only the locale.
            if user_agent.is_some_and(|ua| browser_type_of(ua) == BrowserType::Chromium) {
                builder = builder.accept_languages(chromium_accept_language(&languages));
            }
        }
        if let Some(zone) = self
            .0
            .intl
            .as_ref()
            .and_then(|intl| non_empty(&intl.time_zone))
        {
            builder = builder.timezone(zone);
        }
        builder
    }

    fn map_screen(&self, mut builder: FingerprintBuilder) -> FingerprintBuilder {
        let Some(screen) = &self.0.screen else {
            return builder;
        };
        if let (Some(width), Some(height)) = (
            whole(screen.width).filter(|n| *n > 0),
            whole(screen.height).filter(|n| *n > 0),
        ) {
            builder = builder.screen(width, height);
        }
        if let (Some(width), Some(height)) = (
            whole(screen.avail_width).filter(|n| *n > 0),
            whole(screen.avail_height).filter(|n| *n > 0),
        ) {
            builder = builder.avail_screen(ScreenSize::new(width, height));
        }
        if let Some(ratio) = positive(screen.device_pixel_ratio) {
            builder = builder.pixel_ratio(ratio);
        }
        if let Some(depth) = whole(screen.color_depth).filter(|n| *n > 0) {
            builder = builder.color_depth(depth);
        }
        builder
    }

    /// Applies every answered setting from the probe onto `builder`. Settings
    /// left unknown are recorded in `unanswered`.
    pub(super) fn apply(
        mut self,
        mut builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        builder = self.map_navigator_and_locale(builder);
        builder = self.map_screen(builder);
        builder = self.map_graphics(builder, unanswered);
        builder = self.map_media(builder, unanswered);
        builder = self.map_keyboard(builder, unanswered);
        builder = self.map_storage(builder, unanswered);
        builder = self.map_devices(builder, unanswered);
        self.map_client_hints(builder, unanswered)
    }

    /// The display and preferences the page read through `matchMedia`: all six
    /// features read as known words make the `media_features` setting; a
    /// reading with a feature missing or unknown leaves the setting to the
    /// browser and says so. A probe with no media reading at all is silent: the
    /// script that wrote it did not read them.
    fn map_media(
        &self,
        builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        let Some(media) = self.0.media_features.as_ref().and_then(Value::as_object) else {
            return builder;
        };
        match media_features_of(media) {
            Some(features) => builder.media_features(features),
            None => {
                note_unanswered(
                    unanswered,
                    "media_features",
                    Some("a media feature was not read as a known value"),
                );
                builder
            }
        }
    }

    /// The layout of the keyboard map the page read: the letters of its sample
    /// name one of the three layouts of the setting. A reading that does not (a
    /// browser with no `navigator.keyboard`, a map that failed to load, a layout
    /// none of the three) leaves the setting to the browser and says why. A probe
    /// with no keyboard reading at all is silent: the script that wrote it did
    /// not read one.
    fn map_keyboard(
        &self,
        builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        let Some(reading) = self.0.keyboard.as_ref().and_then(Value::as_object) else {
            return builder;
        };
        let layout = reading
            .get("sample")
            .and_then(Value::as_object)
            .and_then(KeyboardLayout::of_sample);
        if let Some(layout) = layout {
            return builder.keyboard_layout(layout);
        }
        let reason = if let Some(why) = reading.get("unknown").and_then(Value::as_str) {
            why
        } else if reading.get("supported") == Some(&Value::Bool(false)) {
            "the browser has no navigator.keyboard"
        } else {
            "the keyboard map is none of the layouts the setting names"
        };
        note_unanswered(unanswered, "keyboard_layout", Some(reason));
        builder
    }

    /// The quota `navigator.storage.estimate()` reported: a finite number of at
    /// least one byte makes the `storage_quota` setting. A browser with no
    /// `navigator.storage`, or an estimate that failed or gave no number, leaves
    /// the setting to the browser and says why. A probe with no storage reading
    /// at all is silent: the script that wrote it did not read one.
    fn map_storage(
        &self,
        builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        const JS_MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
        let Some(reading) = self.0.storage.as_ref().and_then(Value::as_object) else {
            return builder;
        };
        let quota = reading
            .get("quota")
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite() && (1.0..=JS_MAX_SAFE_INTEGER).contains(n));
        if let Some(quota) = quota {
            return builder.storage_quota(quota.round() as u64);
        }
        let reason = if let Some(why) = reading.get("unknown").and_then(Value::as_str) {
            why
        } else if reading.get("supported") == Some(&Value::Bool(false)) {
            "the browser has no navigator.storage"
        } else {
            "the storage estimate gave no quota"
        };
        note_unanswered(unanswered, "storage_quota", Some(reason));
        builder
    }

    fn map_graphics(
        &self,
        builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        match &self.0.webgl {
            Reading::Present(gl) => {
                match (
                    non_empty(&gl.unmasked_vendor),
                    non_empty(&gl.unmasked_renderer),
                ) {
                    (Some(vendor), Some(renderer)) => builder.webgl(WebGl::new(vendor, renderer)),
                    _ => {
                        unanswered.insert(
                            "webgl".to_owned(),
                            json!("the browser hides the unmasked WebGL strings"),
                        );
                        builder
                    }
                }
            }
            Reading::Absent => {
                unanswered.insert("webgl".to_owned(), json!("WebGL is not available"));
                builder
            }
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "webgl", reason.as_deref());
                builder
            }
        }
    }

    fn map_devices(
        &mut self,
        mut builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        builder = match &self.0.media_devices {
            Reading::Present(devices) => match (
                whole(devices.audio_inputs),
                whole(devices.audio_outputs),
                whole(devices.video_inputs),
            ) {
                (Some(audio_in), Some(audio_out), Some(video_in)) => {
                    builder.media_devices(MediaDevices::counts(audio_in, audio_out, video_in))
                }
                _ => builder,
            },
            Reading::Absent => builder.media_devices(Spoof::Off),
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "media_devices", reason.as_deref());
                builder
            }
        };
        builder = match &self.0.battery {
            Reading::Present(battery) => match (battery.charging, battery.level) {
                (Some(charging), Some(level)) => builder.battery(BatteryProfile {
                    charging,
                    level,
                    charging_time: battery.charging_time.unwrap_or(f64::INFINITY),
                    discharging_time: battery.discharging_time.unwrap_or(f64::INFINITY),
                }),
                _ => builder,
            },
            Reading::Absent => builder.battery(Spoof::Off),
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "battery", reason.as_deref());
                builder
            }
        };
        builder = match &self.0.connection {
            Reading::Present(link) => match (
                non_empty(&link.effective_type),
                whole(link.rtt),
                link.downlink.filter(|d| d.is_finite() && *d >= 0.0),
            ) {
                (Some(effective_type), Some(rtt), Some(downlink)) => {
                    builder.connection(ConnectionProfile {
                        effective_type: effective_type.to_owned(),
                        rtt,
                        downlink,
                        save_data: link.save_data.unwrap_or(false),
                    })
                }
                _ => builder,
            },
            Reading::Absent => builder.connection(Spoof::Off),
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "connection", reason.as_deref());
                builder
            }
        };
        builder = match std::mem::take(&mut self.0.speech) {
            // Mapped to Off rather than Natural because an empty list confirms the browser reported zero voices.
            Reading::Present(speech) if speech.voices.is_empty() => {
                builder.speech_voices(Spoof::Off)
            }
            Reading::Present(speech) => builder.speech_voices(
                speech
                    .voices
                    .into_iter()
                    .map(|voice| SpeechVoice {
                        name: voice.name,
                        lang: voice.lang,
                        default: voice.default,
                        local_service: voice.local_service,
                        voice_uri: voice.voice_uri,
                    })
                    .collect::<Vec<_>>(),
            ),
            Reading::Absent => builder.speech_voices(Spoof::Off),
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "speech_voices", reason.as_deref());
                builder
            }
        };
        match &self.0.bluetooth {
            Reading::Present(bluetooth) => match bluetooth.available {
                Some(available) => builder.bluetooth(available),
                None => {
                    note_unanswered(
                        unanswered,
                        "bluetooth",
                        Some("the API is there but does not say whether an adapter is"),
                    );
                    builder
                }
            },
            Reading::Absent => builder.bluetooth(Spoof::Off),
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "bluetooth", reason.as_deref());
                builder
            }
        }
    }

    fn map_client_hints(
        &mut self,
        builder: FingerprintBuilder,
        unanswered: &mut Map<String, Value>,
    ) -> FingerprintBuilder {
        match std::mem::take(&mut self.0.user_agent_data) {
            Reading::Present(data) => builder.client_hints(ClientHints {
                brands: brands(data.brands),
                full_version_list: brands(data.full_version_list),
                platform: data.platform.unwrap_or_default(),
                platform_version: data.platform_version.unwrap_or_default(),
                architecture: data.architecture.unwrap_or_default(),
                bitness: data.bitness.unwrap_or_default(),
                model: data.model.unwrap_or_default(),
                ua_full_version: data.ua_full_version.unwrap_or_default(),
                mobile: data.mobile.unwrap_or(false),
                wow64: data.wow64.unwrap_or(false),
                form_factors: data.form_factors.unwrap_or_default(),
            }),
            Reading::Absent => builder.client_hints(Spoof::Off),
            Reading::Unknown(reason) => {
                note_unanswered(unanswered, "client_hints", reason.as_deref());
                builder
            }
        }
    }
}

impl RawProbe {
    /// The version of the browser, for the record of the capture.
    pub(super) fn browser_version(&self) -> Option<String> {
        if let Reading::Present(data) = &self.user_agent_data {
            for brand in [
                "Google Chrome",
                "Microsoft Edge",
                "Brave",
                "Opera",
                "Chromium",
            ] {
                if let Some(found) = data.full_version_list.iter().find(|b| b.brand == brand) {
                    return Some(found.version.clone());
                }
            }
            if let Some(version) = non_empty(&data.ua_full_version) {
                return Some(version.to_owned());
            }
        }
        let user_agent = non_empty(&self.navigator.user_agent)?;
        ["Firefox/", "Edg/", "Chrome/", "Version/"]
            .iter()
            .find_map(|token| token_version(user_agent, token))
            .map(str::to_owned)
    }

    fn take_unmapped_webgl(&mut self, out: &mut Map<String, Value>) {
        let Reading::Present(gl) = std::mem::take(&mut self.webgl) else {
            return;
        };
        out.insert(
            "webgl_info".to_owned(),
            json!({
                "vendor": gl.vendor,
                "renderer": gl.renderer,
                "version": gl.version,
                "shading_language_version": gl.shading_language_version,
            }),
        );
        if let Some(extensions) = gl.extensions {
            out.insert("webgl_extensions".to_owned(), Value::from(extensions));
        }
        if let Some(size) = gl.max_texture_size {
            out.insert(
                "webgl_limits".to_owned(),
                json!({
                    "max_texture_size": json_number(size),
                    "max_renderbuffer_size": gl.max_renderbuffer_size.map(json_number),
                    "max_viewport_dims": gl.max_viewport_dims,
                    "max_vertex_uniform_vectors": gl.max_vertex_uniform_vectors.map(json_number),
                    "aliased_line_width_range": gl.aliased_line_width_range,
                    "webgl2": gl.webgl2,
                }),
            );
        }
    }

    fn take_unmapped_intl(&mut self, out: &mut Map<String, Value>) {
        let Some(intl) = self.intl.take() else {
            return;
        };
        if let Some(offset) = intl.offset_minutes {
            out.insert("time_zone_offset_minutes".to_owned(), json_number(offset));
        }
        if let Some(locale) = intl.locale {
            out.insert("intl_locale".to_owned(), Value::from(locale));
        }
        if let (Some(january), Some(july)) = (intl.january_offset_minutes, intl.july_offset_minutes)
        {
            out.insert(
                "time_zone_offsets".to_owned(),
                json!({ "january": json_number(january), "july": json_number(july) }),
            );
        }
        if let Some(locales) = intl.locales
            && !locales.is_null()
        {
            out.insert("intl_locales".to_owned(), locales);
        }
        if intl.date_string.is_some() || intl.number_sample.is_some() {
            out.insert(
                "intl_samples".to_owned(),
                json!({ "date": intl.date_string, "number": intl.number_sample }),
            );
        }
    }

    /// The readings that no setting holds, with the notes of what went wrong.
    pub(super) fn into_unmapped(mut self, unanswered: Map<String, Value>) -> Map<String, Value> {
        fn put(out: &mut Map<String, Value>, key: &str, value: Option<Value>) {
            if let Some(value) = value.filter(|value| !value.is_null()) {
                out.insert(key.to_owned(), value);
            }
        }
        let mut out = Map::new();
        put(&mut out, "secure_context", Some(json!(self.secure_context)));
        put(
            &mut out,
            "webdriver",
            self.navigator.webdriver.map(Value::from),
        );
        put(
            &mut out,
            "plugins_length",
            whole(self.navigator.plugins_length).map(Value::from),
        );
        put(
            &mut out,
            "mime_types_length",
            whole(self.navigator.mime_types_length).map(Value::from),
        );
        put(
            &mut out,
            "cookie_enabled",
            self.navigator.cookie_enabled.map(Value::from),
        );
        put(
            &mut out,
            "do_not_track",
            self.navigator.do_not_track.take().map(Value::from),
        );
        put(
            &mut out,
            "pdf_viewer_enabled",
            self.navigator.pdf_viewer_enabled.map(Value::from),
        );
        put(
            &mut out,
            "global_privacy_control",
            self.navigator.global_privacy_control.map(Value::from),
        );
        if let Some(screen) = self.screen.take() {
            put(
                &mut out,
                "pixel_depth",
                whole(screen.pixel_depth).map(Value::from),
            );
            put(&mut out, "orientation", screen.orientation);
            put(
                &mut out,
                "screen_is_extended",
                screen.is_extended.map(Value::from),
            );
        }
        put(&mut out, "window", self.window.take());
        self.take_unmapped_webgl(&mut out);
        self.take_unmapped_intl(&mut out);
        if let Reading::Present(link) = std::mem::take(&mut self.connection) {
            put(&mut out, "connection_type", link.kind.map(Value::from));
        }
        if !self.permissions.is_empty() {
            put(
                &mut out,
                "permissions",
                Some(Value::Object(std::mem::take(&mut self.permissions))),
            );
        }
        put(
            &mut out,
            "canvas_hash",
            self.canvas_hash.take().map(Value::from),
        );
        put(
            &mut out,
            "audio_hash",
            self.audio_hash.take().map(Value::from),
        );
        put(&mut out, "headless_markers", Some(json!(self.headless)));
        if !self.automation_globals.is_empty() {
            put(
                &mut out,
                "automation_globals",
                Some(json!(self.automation_globals)),
            );
        }
        put(&mut out, "engine", self.engine.take());
        put(
            &mut out,
            "notification_permission",
            self.notification_permission.take().map(Value::from),
        );
        put(&mut out, "media_features", self.media_features.take());
        put(&mut out, "css_media", self.css_media.take());
        put(&mut out, "codecs", self.codecs.take());
        put(&mut out, "webgpu", self.webgpu.take());
        put(&mut out, "keyboard", self.keyboard.take());
        put(&mut out, "storage", self.storage.take());
        put(&mut out, "features", self.features.take());
        put(&mut out, "worker", self.worker.take());
        put(&mut out, "frame", self.frame.take());
        put(&mut out, "fonts_seen", self.fonts.take());
        if !self.errors.is_empty() {
            put(
                &mut out,
                "errors",
                Some(Value::Object(std::mem::take(&mut self.errors))),
            );
        }
        if !unanswered.is_empty() {
            put(&mut out, "unanswered", Some(Value::Object(unanswered)));
        }
        out
    }
}

/// A number as JSON writes it: a whole value as an integer, so that `-120.0` and `-120`
/// are one reading.
fn json_number(number: f64) -> Value {
    const JSON_EXACT_INTEGER_LIMIT: f64 = 9.0e15;
    if number.is_finite() && number.fract() == 0.0 && number.abs() < JSON_EXACT_INTEGER_LIMIT {
        Value::from(number as i64)
    } else {
        Value::from(number)
    }
}

/// The six media features of the setting from a `mediaFeatures` reading, or
/// `None` when one is missing or is not a word its feature has.
fn media_features_of(media: &Map<String, Value>) -> Option<MediaFeatures> {
    let read = |feature: &str| media.get(feature).and_then(Value::as_str);
    let reduce = |feature: &str| match read(feature)? {
        "reduce" => Some(true),
        "no-preference" => Some(false),
        _ => None,
    };
    Some(MediaFeatures {
        color_gamut: match read("color-gamut")? {
            "srgb" => ColorGamut::Srgb,
            "p3" => ColorGamut::P3,
            "rec2020" => ColorGamut::Rec2020,
            _ => return None,
        },
        color_scheme: match read("prefers-color-scheme")? {
            "light" => ColorScheme::Light,
            "dark" => ColorScheme::Dark,
            _ => return None,
        },
        reduced_motion: reduce("prefers-reduced-motion")?,
        reduced_transparency: reduce("prefers-reduced-transparency")?,
        contrast: match read("prefers-contrast")? {
            "no-preference" => Contrast::NoPreference,
            "more" => Contrast::More,
            "less" => Contrast::Less,
            "custom" => Contrast::Custom,
            _ => return None,
        },
        forced_colors: match read("forced-colors")? {
            "none" => false,
            "active" => true,
            _ => return None,
        },
        dynamic_range: match read("dynamic-range") {
            Some("high") => DynamicRange::High,
            Some("standard") | None => DynamicRange::Standard,
            Some(_) => return None,
        },
        pointer: match read("pointer") {
            Some("fine") | None => PointerType::Fine,
            Some("coarse") => PointerType::Coarse,
            Some("none") => PointerType::None,
            Some(_) => return None,
        },
        hover: match read("hover") {
            Some("hover") | None => HoverType::Hover,
            Some("none") => HoverType::None,
            Some(_) => return None,
        },
    })
}

/// Records why a setting was left to the browser.
fn note_unanswered(unanswered: &mut Map<String, Value>, setting: &str, reason: Option<&str>) {
    unanswered.insert(
        setting.to_owned(),
        json!(reason.unwrap_or("the capture script did not answer")),
    );
}
