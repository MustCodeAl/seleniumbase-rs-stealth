use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use super::super::fingerprint::{BrandVersion, BrowserType};

/// An optional API: not there, there with readings, or not asked in a context
/// that could tell.
#[derive(Debug)]
pub(super) enum Reading<T> {
    /// `{ supported: false }`: the browser has no such API.
    Absent,
    /// `{ supported: true, .. }`.
    Present(T),
    /// `{ unknown: reason }`, a failure, or nothing at all.
    Unknown(Option<String>),
}

impl<T> Default for Reading<T> {
    fn default() -> Self {
        Self::Unknown(None)
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Reading<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let reason = value
            .get("unknown")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(match value.get("supported").and_then(Value::as_bool) {
            Some(false) => Self::Absent,
            Some(true) => match serde_json::from_value::<T>(value) {
                Ok(reading) => Self::Present(reading),
                Err(error) => Self::Unknown(Some(format!("a malformed reading: {error}"))),
            },
            None => Self::Unknown(reason),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawProbe {
    pub(super) url: String,
    pub(super) secure_context: bool,
    pub(super) navigator: RawNavigator,
    pub(super) user_agent_data: Reading<RawUserAgentData>,
    pub(super) screen: Option<RawScreen>,
    pub(super) window: Option<Value>,
    pub(super) intl: Option<RawIntl>,
    pub(super) webgl: Reading<RawWebGl>,
    pub(super) media_devices: Reading<RawMediaDevices>,
    pub(super) battery: Reading<RawBattery>,
    pub(super) connection: Reading<RawConnection>,
    pub(super) speech: Reading<RawSpeech>,
    pub(super) bluetooth: Reading<RawBluetooth>,
    pub(super) permissions: Map<String, Value>,
    pub(super) canvas_hash: Option<String>,
    pub(super) audio_hash: Option<String>,
    pub(super) headless: Vec<String>,
    pub(super) automation_globals: Vec<String>,
    pub(super) engine: Option<Value>,
    pub(super) notification_permission: Option<String>,
    pub(super) media_features: Option<Value>,
    pub(super) css_media: Option<Value>,
    pub(super) codecs: Option<Value>,
    pub(super) webgpu: Option<Value>,
    pub(super) keyboard: Option<Value>,
    pub(super) storage: Option<Value>,
    pub(super) features: Option<Value>,
    pub(super) worker: Option<Value>,
    pub(super) frame: Option<Value>,
    pub(super) fonts: Option<Value>,
    pub(super) errors: Map<String, Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawNavigator {
    pub(super) user_agent: Option<String>,
    pub(super) platform: Option<String>,
    pub(super) language: Option<String>,
    pub(super) languages: Option<Vec<String>>,
    pub(super) hardware_concurrency: Option<f64>,
    pub(super) device_memory: Option<f64>,
    pub(super) max_touch_points: Option<f64>,
    pub(super) vendor: Option<String>,
    pub(super) product_sub: Option<String>,
    pub(super) app_version: Option<String>,
    pub(super) oscpu: Option<String>,
    #[serde(rename = "buildID")]
    pub(super) build_id: Option<String>,
    pub(super) webdriver: Option<bool>,
    pub(super) plugins_length: Option<f64>,
    pub(super) mime_types_length: Option<f64>,
    pub(super) cookie_enabled: Option<bool>,
    pub(super) do_not_track: Option<String>,
    pub(super) pdf_viewer_enabled: Option<bool>,
    pub(super) global_privacy_control: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawScreen {
    pub(super) width: Option<f64>,
    pub(super) height: Option<f64>,
    pub(super) avail_width: Option<f64>,
    pub(super) avail_height: Option<f64>,
    pub(super) color_depth: Option<f64>,
    pub(super) pixel_depth: Option<f64>,
    pub(super) device_pixel_ratio: Option<f64>,
    pub(super) orientation: Option<Value>,
    pub(super) is_extended: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawIntl {
    pub(super) time_zone: Option<String>,
    pub(super) locale: Option<String>,
    pub(super) offset_minutes: Option<f64>,
    pub(super) january_offset_minutes: Option<f64>,
    pub(super) july_offset_minutes: Option<f64>,
    pub(super) date_string: Option<String>,
    pub(super) number_sample: Option<String>,
    pub(super) locales: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawWebGl {
    pub(super) vendor: Option<String>,
    pub(super) renderer: Option<String>,
    pub(super) version: Option<String>,
    pub(super) shading_language_version: Option<String>,
    pub(super) unmasked_vendor: Option<String>,
    pub(super) unmasked_renderer: Option<String>,
    pub(super) max_texture_size: Option<f64>,
    pub(super) max_renderbuffer_size: Option<f64>,
    pub(super) max_viewport_dims: Option<Value>,
    pub(super) max_vertex_uniform_vectors: Option<f64>,
    pub(super) aliased_line_width_range: Option<Value>,
    pub(super) extensions: Option<Vec<String>>,
    pub(super) webgl2: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawBrand {
    pub(super) brand: String,
    pub(super) version: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawUserAgentData {
    pub(super) brands: Vec<RawBrand>,
    pub(super) mobile: Option<bool>,
    pub(super) platform: Option<String>,
    pub(super) architecture: Option<String>,
    pub(super) bitness: Option<String>,
    pub(super) model: Option<String>,
    pub(super) platform_version: Option<String>,
    pub(super) ua_full_version: Option<String>,
    pub(super) full_version_list: Vec<RawBrand>,
    pub(super) wow64: Option<bool>,
    pub(super) form_factors: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawMediaDevices {
    pub(super) audio_inputs: Option<f64>,
    pub(super) audio_outputs: Option<f64>,
    pub(super) video_inputs: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawBattery {
    pub(super) charging: Option<bool>,
    pub(super) level: Option<f64>,
    pub(super) charging_time: Option<f64>,
    pub(super) discharging_time: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawConnection {
    pub(super) effective_type: Option<String>,
    pub(super) rtt: Option<f64>,
    pub(super) downlink: Option<f64>,
    pub(super) save_data: Option<bool>,
    #[serde(rename = "type")]
    pub(super) kind: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawVoice {
    pub(super) name: String,
    pub(super) lang: String,
    pub(super) default: bool,
    pub(super) local_service: bool,
    #[serde(rename = "voiceURI")]
    pub(super) voice_uri: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawSpeech {
    pub(super) voices: Vec<RawVoice>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawBluetooth {
    pub(super) available: Option<bool>,
}

/// A whole, non-negative number from a reading that may arrive as `8` or `8.0`.
pub(super) fn whole(number: Option<f64>) -> Option<u32> {
    number
        .filter(|n| n.is_finite() && (0.0..=f64::from(u32::MAX)).contains(n))
        .map(|n| n.round() as u32)
}

/// A positive, finite number.
pub(super) fn positive(number: Option<f64>) -> Option<f64> {
    number.filter(|n| n.is_finite() && *n > 0.0)
}

/// A text that says something.
pub(super) fn non_empty(text: &Option<String>) -> Option<&str> {
    text.as_deref().filter(|text| !text.is_empty())
}

/// The version after `token` in a user agent (`Chrome/155.0.0.0` gives
/// `155.0.0.0`).
pub(super) fn token_version<'a>(user_agent: &'a str, token: &str) -> Option<&'a str> {
    let rest = user_agent.split(token).nth(1)?;
    let version = rest
        .split(|c: char| c.is_whitespace() || c == ';' || c == ')')
        .next()?;
    (!version.is_empty()).then_some(version)
}

/// The persona a user agent names.
pub(super) fn browser_type_of(user_agent: &str) -> BrowserType {
    let ios = user_agent.contains("iPhone") || user_agent.contains("iPad");
    if user_agent.contains("Firefox/") {
        BrowserType::Firefox
    } else if ios
        && !user_agent.contains("Chrome/")
        && !user_agent.contains("CriOS/")
        && !user_agent.contains("FxiOS/")
        && !user_agent.contains("EdgiOS/")
    {
        BrowserType::MobileSafari
    } else if user_agent.contains("Safari/")
        && user_agent.contains("Macintosh;")
        && !user_agent.contains("Chrome/")
        && !user_agent.contains("Chromium/")
        && !user_agent.contains("Edg/")
        && !user_agent.contains("OPR/")
    {
        BrowserType::Safari
    } else {
        BrowserType::Chromium
    }
}

/// The `Accept-Language` header Chromium builds from `navigator.languages`: the
/// first tag as it is, the others with falling quality values (`en-US,en;q=0.9`).
pub(super) fn chromium_accept_language(languages: &[&str]) -> String {
    const QUALITY_WEIGHT_BASE: usize = 10;
    languages
        .iter()
        .enumerate()
        .map(|(index, tag)| {
            if index == 0 {
                (*tag).to_owned()
            } else {
                format!(
                    "{tag};q=0.{}",
                    QUALITY_WEIGHT_BASE.saturating_sub(index).max(1)
                )
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn brands(raw: Vec<RawBrand>) -> Vec<BrandVersion> {
    raw.into_iter()
        .map(|b| BrandVersion::new(b.brand, b.version))
        .collect()
}
