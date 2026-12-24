use serde::{Deserialize, Serialize};

use crate::identity::fingerprint as evasion_fp;
use crate::identity::fingerprint::{
    AudioNoise, BatteryProfile, CanvasNoise, ClientHints, ConnectionProfile, Fingerprint,
    FingerprintBuilder, Geolocation, KeyboardLayout, MediaDeviceSpec, MediaDevices, MediaFeatures,
    OsType, QuicMode, ScreenSize, SpeechVoice, Spoof, StealthPolicy, WebGl, WebRtcAddresses,
    WebRtcPolicy,
};
use seleniumbase_rs::browser::config::{Browser, BrowserConfig, DriverMode};
#[cfg(feature = "webdriver")]
use seleniumbase_rs::error::SeleniumBaseError;

/// Top-level external browser profile payload.
///
/// [`to_browser_config`](Self::to_browser_config) and
/// [`to_fingerprint`](Self::to_fingerprint) apply the fields they read.
/// `auto_update_core`, `core_minor_version`, `tags`, `times` and `notes` are
/// kept on the value and are not read when launching.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProfileParams {
    /// With [`folder_id`](Self::folder_id), the seed of values the payload draws.
    pub name: String,
    /// Which browser. `firefox` and `stealthfox` are Firefox. Anything else is
    /// Chrome. Absent from the JSON, this is `chromium`.
    #[serde(default = "default_browser_type")]
    pub browser_type: String,
    /// Names `./profile-data/<id>` when storage is local. Characters other than
    /// letters, digits, `-` and `_` become `_`. Absent from the JSON, this is
    /// `default`.
    #[serde(default = "default_folder_id")]
    pub folder_id: String,
    /// The operating system the fingerprint claims. `android` and `ios` launch
    /// mobile emulation. Absent from the JSON, this is `windows`.
    #[serde(default = "default_os_type")]
    pub os_type: String,
    /// How the browser is driven. `playwright` and `puppeteer` use CDP,
    /// `selenium` uses WebDriver, and anything else is UC mode, except Firefox,
    /// which stays on WebDriver. Absent from the JSON, this is `selenium`.
    #[serde(default = "default_automation")]
    pub automation: String,
    /// Launches the browser without a window.
    #[serde(default)]
    pub is_headless: bool,
    /// The Chromium major a drawn user agent claims, when the payload's browser
    /// is Chromium.
    #[serde(default)]
    pub core_version: Option<u32>,
    /// Kept on the payload. Launching does not read it.
    #[serde(default)]
    pub core_minor_version: Option<u32>,
    /// Kept on the payload. Launching does not read it. Absent from the JSON,
    /// this is `true`.
    #[serde(default = "default_auto_update_core")]
    pub auto_update_core: bool,
    /// Kept on the payload. Launching does not read it.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Kept on the payload. Launching does not read it. Absent from the JSON,
    /// this is `1`.
    #[serde(default = "default_times")]
    pub times: u32,
    /// Kept on the payload. Launching does not read it.
    #[serde(default)]
    pub notes: String,
    /// Masking flags, the fingerprint section, storage, a proxy, and start pages.
    pub parameters: Parameters,
}

/// The nested body of a [`ProfileParams`].
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Parameters {
    /// Masking words such as `mask`, `natural` or `auto`, or a literal value.
    #[serde(default)]
    pub flags: ProfileFlags,
    /// The fingerprint section, in the payload's own nested shape.
    #[serde(default)]
    pub fingerprint: ProfileFingerprint,
    /// Whether the profile stays on disk and keeps its service worker.
    #[serde(default)]
    pub storage: StorageOptions,
    /// The proxy, when the payload names one.
    #[serde(default)]
    pub proxy: Option<ProfileProxy>,
    /// Pages to open at start. [`ProfileParams::start_urls`] keeps at most five
    /// web pages.
    #[serde(default)]
    pub custom_start_urls: Vec<String>,
}

/// The masking flags of a payload, as the strings a payload carries: a keyword
/// such as `"mask"`, `"natural"` or `"auto"`, or a literal value such as
/// `"1920x1080x24"`. [`ProfileParams::to_fingerprint`] turns them into the
/// settings and the [`StealthPolicy`] of a [`Fingerprint`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProfileFlags {
    #[serde(default = "default_webrtc_policy")]
    pub webrtc_policy: String,
    #[serde(default = "default_proxy")]
    pub proxy: String,
    #[serde(default = "default_geolocation_popup")]
    pub geolocation_popup: String,
    #[serde(default = "default_audio_noise")]
    pub audio_noise: String,
    #[serde(default = "default_canvas_noise")]
    pub canvas_noise: String,
    #[serde(default = "default_ports")]
    pub ports: String,
    #[serde(default = "default_navigator")]
    pub navigator: String,
    #[serde(default = "default_localization")]
    pub localization: String,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_webgl")]
    pub webgl: String,
    #[serde(default = "default_fonts")]
    pub fonts: String,
    #[serde(default = "default_media_devices")]
    pub media_devices: String,
    #[serde(default = "default_screen")]
    pub screen: String,
    #[serde(default = "default_geolocation")]
    pub geolocation: String,
    #[serde(default = "default_quic_mode")]
    pub quic_mode: String,
    #[serde(default = "default_startup_behavior")]
    pub startup_behavior: String,
    #[serde(default)]
    pub battery: Option<String>,
    #[serde(default)]
    pub connection: Option<String>,
    #[serde(default)]
    pub storage_quota: Option<String>,
    #[serde(default)]
    pub speech_voices: Option<String>,
    #[serde(default)]
    pub bluetooth: Option<String>,
    #[serde(default)]
    pub client_hints: Option<String>,
    #[serde(default)]
    pub disable_csp: bool,
    #[serde(default)]
    pub grant_permissions: bool,
    #[serde(default)]
    pub native_spoofing: bool,
}

impl Default for ProfileFlags {
    fn default() -> Self {
        Self {
            webrtc_policy: default_webrtc_policy(),
            proxy: default_proxy(),
            geolocation_popup: default_geolocation_popup(),
            audio_noise: default_audio_noise(),
            canvas_noise: default_canvas_noise(),
            ports: default_ports(),
            navigator: default_navigator(),
            localization: default_localization(),
            timezone: default_timezone(),
            webgl: default_webgl(),
            fonts: default_fonts(),
            media_devices: default_media_devices(),
            screen: default_screen(),
            geolocation: default_geolocation(),
            quic_mode: default_quic_mode(),
            startup_behavior: default_startup_behavior(),
            battery: None,
            connection: None,
            storage_quota: None,
            speech_voices: None,
            bluetooth: None,
            client_hints: None,
            disable_csp: false,
            grant_permissions: false,
            native_spoofing: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StorageOptions {
    #[serde(default = "default_is_local")]
    pub is_local: bool,
    #[serde(default = "default_save_service_worker")]
    pub save_service_worker: bool,
}

impl Default for StorageOptions {
    fn default() -> Self {
        Self {
            is_local: default_is_local(),
            save_service_worker: default_save_service_worker(),
        }
    }
}

/// The fingerprint section of a payload, in the shape of the payload (nested
/// `navigator`, `screen` and so on). [`ProfileParams::to_fingerprint`] turns it
/// into a [`Fingerprint`].
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProfileFingerprint {
    #[serde(default)]
    pub navigator: Option<NavigatorFingerprint>,
    #[serde(default)]
    pub localization: Option<LocalizationFingerprint>,
    #[serde(default)]
    pub max_touch_points: Option<u32>,
    #[serde(default)]
    pub timezone: Option<TimezoneFingerprint>,
    #[serde(default)]
    pub webgl: Option<GraphicFingerprint>,
    #[serde(default)]
    pub webrtc: Option<WebrtcFingerprint>,
    #[serde(default)]
    pub media_devices: Option<MediaDevicesFingerprint>,
    #[serde(default)]
    pub screen: Option<ScreenFingerprint>,
    #[serde(default)]
    pub avail_screen: Option<ScreenFingerprint>,
    #[serde(default)]
    pub geolocation: Option<GeolocationFingerprint>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub fonts: Vec<String>,
    #[serde(default)]
    pub battery: Option<BatteryProfile>,
    #[serde(default)]
    pub connection: Option<ConnectionProfile>,
    #[serde(default)]
    pub storage_quota: Option<u64>,
    #[serde(default)]
    pub speech_voices: Option<Vec<SpeechVoice>>,
    #[serde(default)]
    pub bluetooth: Option<bool>,
    #[serde(default)]
    pub client_hints: Option<ClientHints>,
    #[serde(default)]
    pub keyboard_layout: Option<KeyboardLayout>,
    #[serde(default)]
    pub media_features: Option<MediaFeatures>,
    #[serde(default)]
    pub cmd_params: CmdParams,

    /// Direct user agent string (aligned with `Fingerprint::user_agent`).
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Direct platform string (aligned with `Fingerprint::platform`).
    #[serde(default)]
    pub platform: Option<String>,
    /// Direct languages string (aligned with `Fingerprint::languages`).
    #[serde(default)]
    pub languages: Option<String>,
    /// Direct hardware concurrency (aligned with `Fingerprint::hardware_concurrency`).
    #[serde(default)]
    pub hardware_concurrency: Option<u32>,
    /// Direct device memory (aligned with `Fingerprint::device_memory`).
    #[serde(default)]
    pub device_memory: Option<f64>,
    /// Direct WebGL vendor string (aligned with `Fingerprint::webgl`).
    #[serde(default)]
    pub webgl_vendor: Option<String>,
    /// Direct WebGL renderer string (aligned with `Fingerprint::webgl`).
    #[serde(default)]
    pub webgl_renderer: Option<String>,
    /// Direct canvas noise policy (aligned with `Fingerprint::canvas_noise`).
    #[serde(default)]
    pub canvas_noise: Option<String>,
    /// Direct audio noise policy (aligned with `Fingerprint::audio_noise`).
    #[serde(default)]
    pub audio_noise: Option<String>,
    /// Direct WebRTC policy (aligned with `Fingerprint::webrtc_policy`).
    #[serde(default)]
    pub webrtc_policy: Option<String>,
    /// Direct audio sample rate in Hz (aligned with `Fingerprint::audio_sample_rate`).
    #[serde(default)]
    pub audio_sample_rate: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct NavigatorFingerprint {
    #[serde(default)]
    pub hardware_concurrency: Option<u32>,
    #[serde(default)]
    pub device_memory: Option<f64>,
    pub user_agent: String,
    pub platform: String,
    #[serde(default)]
    pub os_cpu: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct LocalizationFingerprint {
    #[serde(default)]
    pub languages: String,
    #[serde(default)]
    pub locale: String,
    #[serde(default)]
    pub accept_languages: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TimezoneFingerprint {
    pub zone: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct GraphicFingerprint {
    pub renderer: String,
    pub vendor: String,
    #[serde(default)]
    pub vendor_id: String,
    #[serde(default)]
    pub renderer_id: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct WebrtcFingerprint {
    pub public_ip: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct MediaDevicesFingerprint {
    #[serde(default)]
    pub audio_outputs: u32,
    #[serde(default)]
    pub audio_inputs: u32,
    #[serde(default)]
    pub video_inputs: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ScreenFingerprint {
    pub width: u32,
    pub height: u32,
    #[serde(default = "default_pixel_ratio")]
    pub pixel_ratio: f64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct GeolocationFingerprint {
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default)]
    pub accuracy: f64,
    #[serde(default)]
    pub altitude: f64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CmdParams {
    #[serde(default)]
    pub params: Vec<CmdParam>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CmdParam {
    pub flag: String,
    #[serde(default)]
    pub value: String,
}

/// The proxy section of a payload. [`ProfileParams::to_fingerprint`] turns it
/// into the [`ProxyConfig`](evasion_fp::ProxyConfig) of a [`Fingerprint`].
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct ProfileProxy {
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub save_traffic: bool,
}

// Written by hand so that logging a profile never prints the password.
impl std::fmt::Debug for ProfileProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileProxy")
            .field("proxy_type", &self.proxy_type)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("save_traffic", &self.save_traffic)
            .finish()
    }
}

fn default_pixel_ratio() -> f64 {
    1.0
}

fn default_browser_type() -> String {
    "chromium".into()
}
fn default_folder_id() -> String {
    "default".into()
}
fn default_os_type() -> String {
    "windows".into()
}
fn default_automation() -> String {
    "selenium".into()
}
fn default_auto_update_core() -> bool {
    true
}
fn default_times() -> u32 {
    1
}

// The default of a flag a payload leaves out is `auto`, so the values the
// payload holds decide and nothing is drawn that nobody asked for. The two
// exceptions keep their old meaning: the ports the payload lists are blocked,
// and QUIC is off.
fn default_webrtc_policy() -> String {
    "auto".into()
}
fn default_proxy() -> String {
    "auto".into()
}
fn default_geolocation_popup() -> String {
    "auto".into()
}
fn default_audio_noise() -> String {
    "auto".into()
}
fn default_canvas_noise() -> String {
    "mask".into()
}
fn default_ports() -> String {
    "mask".into()
}
fn default_navigator() -> String {
    "auto".into()
}
fn default_localization() -> String {
    "auto".into()
}
fn default_timezone() -> String {
    "auto".into()
}
fn default_webgl() -> String {
    "auto".into()
}
fn default_fonts() -> String {
    "auto".into()
}
fn default_media_devices() -> String {
    "auto".into()
}
fn default_screen() -> String {
    "auto".into()
}
fn default_geolocation() -> String {
    "auto".into()
}
fn default_quic_mode() -> String {
    "disabled".into()
}
fn default_startup_behavior() -> String {
    "recover".into()
}

fn default_is_local() -> bool {
    true
}
fn default_save_service_worker() -> bool {
    true
}

/// What one payload word says about a key.
///
/// Every flag of a payload reads the same words, whichever key it is on, and
/// the words fall into four groups. A key adds literal values of its own (a
/// screen as `1920x1080x24`, a time zone, a user agent) and a few synonyms; see
/// the table in the documentation of [`ProfileParams::to_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Word {
    /// The browser's own value, whatever values the payload holds: `natural`,
    /// `native`, `pass_through`, `whitelist`.
    Natural,
    /// The values the payload holds, and the browser's own for the rest:
    /// `auto`.
    Auto,
    /// The values the payload holds, and a drawn one for the rest: `mask`,
    /// `spoof`, `custom`, `generic`, `random`, `noise`.
    Random,
    /// The API turned off, for the keys where that means something: `off`,
    /// `disabled`, `block`, `empty`.
    Off,
}

/// How one flag reads: one of the words, or a literal value of the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reading<'a> {
    Word(Word),
    Literal(&'a str),
}

/// The word `text` is, if it is one.
fn classify(text: &str, synonyms: &[(&str, Word)]) -> Option<Word> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some((_, word)) = synonyms.iter().find(|(name, _)| *name == lower) {
        return Some(*word);
    }
    match lower.as_str() {
        "" | "auto" => Some(Word::Auto),
        "natural" | "native" | "pass_through" | "whitelist" => Some(Word::Natural),
        "mask" | "spoof" | "custom" | "generic" | "random" | "noise" => Some(Word::Random),
        "off" | "disabled" | "block" | "empty" => Some(Word::Off),
        _ => None,
    }
}

/// Reads the flag `key`: a word, else a literal value of the key, else an
/// unknown keyword, which is logged and read as `natural` rather than
/// guessed at.
fn read<'a>(
    key: &str,
    text: &'a str,
    synonyms: &[(&str, Word)],
    is_literal: impl Fn(&str) -> bool,
) -> Reading<'a> {
    if let Some(word) = classify(text, synonyms) {
        return Reading::Word(word);
    }
    if is_literal(text.trim()) {
        return Reading::Literal(text.trim());
    }
    tracing::warn!(
        key,
        keyword = text,
        "unknown keyword in a profile flag; reading it as natural"
    );
    Reading::Word(Word::Natural)
}

#[derive(Clone, Copy)]
enum DrawPolicy {
    Fixed,
    Drawable,
}

#[derive(Clone, Copy)]
enum OffPolicy {
    Reject,
    Allow,
}

/// The state of one setting, given the word of its flag and the value the
/// payload holds for it.
///
/// A word that asks for a state the setting cannot have is logged and read as natural.
fn settle<T>(
    key: &str,
    word: Word,
    given: Option<T>,
    draw: DrawPolicy,
    off: OffPolicy,
) -> Spoof<T> {
    match word {
        Word::Natural => Spoof::Natural,
        Word::Auto => given.map_or(Spoof::Natural, Spoof::Value),
        Word::Random if matches!(draw, DrawPolicy::Drawable) => {
            given.map_or(Spoof::Random, Spoof::Value)
        }
        Word::Random => given.map_or_else(
            || {
                tracing::warn!(key, "this setting has no random value; leaving it natural");
                Spoof::Natural
            },
            Spoof::Value,
        ),
        Word::Off if matches!(off, OffPolicy::Allow) => Spoof::Off,
        Word::Off => {
            tracing::warn!(key, "this setting has no off state; leaving it natural");
            Spoof::Natural
        }
    }
}

/// A word, or a literal read as `mask` with the value the literal names.
fn word_of(reading: Reading<'_>) -> Word {
    match reading {
        Reading::Word(word) => word,
        Reading::Literal(_) => Word::Random,
    }
}

fn parse_canvas_noise(raw: &str) -> CanvasNoise {
    match raw.trim().to_ascii_lowercase().as_str() {
        "random" => CanvasNoise::Random,
        "low" => CanvasNoise::Low,
        "persistent" | "mask" | "spoof" | "custom" | "generic" | "noise" => CanvasNoise::Persistent,
        other => {
            if classify(other, &[]).is_none() {
                tracing::warn!(
                    key = "canvas_noise",
                    keyword = raw,
                    "unknown keyword in a profile flag; reading it as natural"
                );
            }
            CanvasNoise::Natural
        }
    }
}

fn parse_audio_noise(raw: &str) -> AudioNoise {
    match raw.trim().to_ascii_lowercase().as_str() {
        "random" => AudioNoise::Random,
        "mask" | "spoof" | "custom" | "generic" | "noise" | "persistent" => AudioNoise::Persistent,
        other => {
            if classify(other, &[]).is_none() {
                tracing::warn!(
                    key = "audio_noise",
                    keyword = raw,
                    "unknown keyword in a profile flag; reading it as natural"
                );
            }
            AudioNoise::Natural
        }
    }
}

fn parse_quic(raw: &str) -> QuicMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "enabled" => QuicMode::Enabled,
        "disabled" => QuicMode::Disabled,
        "force_http2" | "forcehttp2" => QuicMode::ForceHttp2,
        other => {
            if classify(other, &[]).is_none() {
                tracing::warn!(
                    key = "quic_mode",
                    keyword = raw,
                    "unknown keyword in a profile flag; reading it as natural"
                );
            }
            QuicMode::Natural
        }
    }
}

fn parse_os(raw: &str) -> OsType {
    match raw.to_lowercase().as_str() {
        "macos" => OsType::Macos,
        "linux" => OsType::Linux,
        "android" => OsType::Android,
        "ios" | "ipados" => OsType::Ios,
        _ => OsType::Windows,
    }
}

fn parse_dimensions(raw: &str) -> Option<(u32, u32, u32)> {
    const DEFAULT_COLOR_DEPTH_BITS: u32 = 24;
    let parts: Vec<&str> = raw.split('x').collect();
    if parts.len() >= 2 {
        let width = parts[0].parse().ok()?;
        let height = parts[1].parse().ok()?;
        let depth = parts
            .get(2)
            .and_then(|part| part.parse().ok())
            .unwrap_or(DEFAULT_COLOR_DEPTH_BITS);
        return Some((width, height, depth));
    }
    None
}

fn parse_coordinates(raw: &str) -> Option<(f64, f64, f64)> {
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() >= 2
        && let (Ok(latitude), Ok(longitude)) = (parts[0].trim().parse(), parts[1].trim().parse())
    {
        let altitude = parts
            .get(2)
            .and_then(|part| part.trim().parse().ok())
            .unwrap_or(0.0);
        return Some((latitude, longitude, altitude));
    }
    None
}

/// The text of a payload value, or `None` when it is empty or blank: a payload
/// writes `""` for a value it does not give.
fn given_text(raw: &str) -> Option<String> {
    let text = raw.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// A literal graphics flag: `vendor~renderer`, with both parts present.
fn parse_vendor_renderer(raw: &str) -> Option<(String, String)> {
    let (vendor, renderer) = raw.split_once('~')?;
    let (vendor, renderer) = (vendor.trim(), renderer.split('~').next()?.trim());
    (!vendor.is_empty() && !renderer.is_empty()).then(|| (vendor.to_string(), renderer.to_string()))
}

/// A literal navigator flag: a user agent, which opens with `Mozilla/<digit>`
/// and has its platform token in parentheses.
fn is_user_agent(raw: &str) -> bool {
    raw.strip_prefix("Mozilla/")
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        && raw.contains('(')
        && raw.contains(')')
}

/// A language tag: two or three letters, then the subtags that follow (`-US`,
/// `-Hant-TW`). `needs_region` asks for at least one subtag.
fn is_language_tag(raw: &str, needs_region: bool) -> bool {
    const MIN_PRIMARY_SUBTAG_LEN: usize = 2;
    const MAX_PRIMARY_SUBTAG_LEN: usize = 3;
    let mut parts = raw.split('-');
    let language = parts.next().unwrap_or("");
    if !(MIN_PRIMARY_SUBTAG_LEN..=MAX_PRIMARY_SUBTAG_LEN).contains(&language.len())
        || !language.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    let mut subtags = 0;
    for subtag in parts {
        if subtag.is_empty() || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        subtags += 1;
    }
    subtags > 0 || !needs_region
}

/// A literal localization flag: a locale such as `de-DE`, or an
/// `Accept-Language` list that opens with one (`en-US,en;q=0.9`). It gives the
/// locale (the first tag), the language list (the tags) and the header (the
/// text).
fn parse_localization(raw: &str) -> Option<(String, String, String)> {
    let mut tags = Vec::new();
    for (index, item) in raw.split(',').enumerate() {
        let (tag, weight) = match item.split_once(';') {
            Some((tag, weight)) => (tag.trim(), Some(weight.trim())),
            None => (item.trim(), None),
        };
        // The locale needs its region; a later language may be bare (`en`).
        let tag_ok = is_language_tag(tag, index == 0);
        let weight_ok = weight.is_none_or(|w| {
            w.strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f32>().ok())
                .is_some_and(|q| (0.0..=1.0).contains(&q))
        });
        if !tag_ok || !weight_ok {
            return None;
        }
        tags.push(tag);
    }
    let locale = (*tags.first()?).to_owned();
    Some((locale, tags.join(","), raw.trim().to_owned()))
}

/// A literal time zone flag: an IANA name such as `Europe/Berlin` or
/// `America/Argentina/Buenos_Aires`.
fn is_zone_name(raw: &str) -> bool {
    let mut segments = 0;
    for segment in raw.split('/') {
        let well_formed = !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'));
        if !well_formed {
            return false;
        }
        segments += 1;
    }
    segments >= 2 && raw.starts_with(|c: char| c.is_ascii_alphabetic())
}

/// A literal fonts flag: a comma-separated list. One font alone is not one,
/// because any word would be a font; a single font goes in the payload's
/// `fingerprint.fonts` section.
fn parse_font_list(raw: &str) -> Option<Vec<String>> {
    if !raw.contains(',') {
        return None;
    }
    let fonts: Vec<String> = raw
        .split(',')
        .map(|font| font.trim().to_string())
        .filter(|font| !font.is_empty())
        .collect();
    (!fonts.is_empty()).then_some(fonts)
}

fn parse_media_device_specs(raw: &str) -> Vec<MediaDeviceSpec> {
    const MIN_DEVICE_SPEC_FIELDS: usize = 3;
    raw.split('|')
        .filter_map(|entry| {
            let parts: Vec<&str> = entry.split(':').collect();
            if parts.len() >= MIN_DEVICE_SPEC_FIELDS {
                Some(MediaDeviceSpec {
                    kind: parts[0].trim().to_string(),
                    device_id: parts[1].trim().to_string(),
                    group_id: "grp-0".to_string(),
                    label: parts[2].trim().to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// The devices a literal media flag names: `2_mic_1_cam`, or a `|`-separated
/// list of `kind:id:label`.
fn parse_media_devices(raw: &str) -> Option<MediaDevices> {
    if raw.to_ascii_lowercase().starts_with("2_mic_1_cam") {
        return Some(MediaDevices::counts(2, 1, 1));
    }
    if raw.contains(':') && raw.contains('|') {
        let specs = parse_media_device_specs(raw);
        let count = |kind: &str| specs.iter().filter(|dev| dev.kind == kind).count() as u32;
        return Some(MediaDevices {
            audio_inputs: count("audioinput").max(1),
            audio_outputs: count("audiooutput").max(1),
            video_inputs: count("videoinput").max(1),
            labelled: specs,
        });
    }
    None
}

/// The ports a literal ports flag names: `block:80,81` or `80,81`.
fn parse_ports(raw: &str) -> Option<Vec<u16>> {
    let lower = raw.trim().to_ascii_lowercase();
    let list = lower.strip_prefix("block:").unwrap_or(&lower);
    let ports: Vec<u16> = list
        .split(',')
        .filter_map(|part| part.trim().parse().ok())
        .collect();
    (!ports.is_empty()).then_some(ports)
}

fn parse_proxy_url(raw: &str) -> Option<evasion_fp::ProxyConfig> {
    const DEFAULT_SOCKS5_PROXY_PORT: u16 = 1080;
    const DEFAULT_HTTP_PROXY_PORT: u16 = 8080;

    let parsed = url::Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "socks5" | "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_string();
    // Strip IPv6 brackets because `url::Url` keeps them while downstream proxy consumers expect bare addresses.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .map(String::from)
        .unwrap_or(host);
    let port = parsed.port().unwrap_or(match scheme {
        "socks5" => DEFAULT_SOCKS5_PROXY_PORT,
        _ => DEFAULT_HTTP_PROXY_PORT,
    });
    let username = Some(parsed.username().to_string()).filter(|user| !user.is_empty());
    let password = parsed.password().map(ToOwned::to_owned);
    Some(evasion_fp::ProxyConfig {
        r#type: scheme.to_string(),
        host,
        port,
        username,
        password,
        save_traffic: false,
    })
}

/// The addresses a literal WebRTC flag names: `public:1.2.3.4|local:10.0.0.2`.
fn parse_webrtc_addresses(raw: &str) -> Option<WebRtcAddresses> {
    let mut addresses = WebRtcAddresses::default();
    for entry in raw.split('|') {
        let mut parts = entry.splitn(2, ':');
        let key = parts.next().unwrap_or("").trim().to_lowercase();
        let value = parts.next().unwrap_or("").trim();
        let value = value
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(value);
        match key.as_str() {
            "public" => addresses.public_ip = Some(value.to_string()),
            "local" => addresses.local_ip = Some(value.to_string()),
            _ => {}
        }
    }
    (addresses.public_ip.is_some() || addresses.local_ip.is_some()).then_some(addresses)
}

/// A seed that belongs to the profile, so what is drawn for it is the same on
/// every launch: the 64-bit FNV-1a hash of its folder and its name.
fn profile_seed(folder_id: &str, name: &str) -> u64 {
    const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;
    folder_id
        .bytes()
        .chain(std::iter::once(0))
        .chain(name.bytes())
        .fold(FNV1A_OFFSET_BASIS, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(FNV1A_PRIME)
        })
}

impl ProfileParams {
    /// Converts the external profile payload into a [`Fingerprint`] that can
    /// be injected into a browser session.
    ///
    /// The payload keeps its own format. Each flag is a keyword or a literal
    /// value of its key, and the nested sections (`navigator`, `screen`, ...)
    /// hold values. Every key reads the same words, and each setting ends up
    /// in one of the four states of a [`Spoof`](evasion_fp::Spoof). The words,
    /// the literal format of each key and the keys that differ are in one table,
    /// in `docs/stealth/profiles.md`.
    ///
    /// An unknown keyword, and a literal that is not in the format of its key,
    /// is logged and read as Natural, never guessed at. A section value that is
    /// an empty string is a value the payload does not give.
    ///
    /// The profile's folder and name seed the draw, so a profile gets the same
    /// drawn values on every launch. The built-in policy is
    /// [`StealthPolicy::balanced`]; the flags `canvas_noise`, `audio_noise`,
    /// `quic_mode`, `ports`, `disable_csp`, `grant_permissions` and
    /// `native_spoofing` change it, and `webrtc_policy` sets the WebRTC
    /// IP-handling policy.
    ///
    /// A setting that is asked for at random but cannot be drawn (a random
    /// locale next to a time zone this crate has no table row for) is logged
    /// and left natural.
    pub fn to_fingerprint(&self) -> Fingerprint {
        let builder = self.fingerprint_builder();
        match builder.clone().build() {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "a profile asks for a value that cannot be drawn; leaving the drawn settings natural"
                );
                builder
                    .without_random()
                    .build()
                    .unwrap_or_else(|fallback_error| {
                        tracing::warn!(%fallback_error, "fallback fingerprint builder failed");
                        Fingerprint::default()
                    })
            }
        }
    }

    /// The builder of [`to_fingerprint`](Self::to_fingerprint).
    fn fingerprint_builder(&self) -> FingerprintBuilder {
        let flags = &self.parameters.flags;
        let section = &self.parameters.fingerprint;
        let canvas = parse_canvas_noise(&flags.canvas_noise);

        let mut cmd_params = std::collections::HashMap::new();
        for param in &section.cmd_params.params {
            cmd_params.insert(param.flag.clone(), param.value.clone());
        }

        let mut builder = Fingerprint::builder()
            .os_type(parse_os(&self.os_type))
            .seed(profile_seed(&self.folder_id, &self.name))
            .policy(StealthPolicy::balanced())
            .canvas_noise(canvas)
            .audio_noise(parse_audio_noise(&flags.audio_noise))
            .quic(parse_quic(&flags.quic_mode))
            .disable_csp(flags.disable_csp)
            .grant_permissions(flags.grant_permissions)
            .native_spoofing(flags.native_spoofing)
            .local_storage(self.parameters.storage.is_local)
            .save_service_worker(self.parameters.storage.save_service_worker)
            .custom_start_urls(self.parameters.custom_start_urls.clone())
            .cmd_params(cmd_params);

        // Ignore core_version for non-Chromium personas because their payload
        // major names Firefox or Safari rather than a Chrome release.
        if let Some(major) = self.core_version.filter(|_| self.claims_chromium()) {
            builder = builder.core_version(major);
        }
        builder = self.blocked_ports(builder);
        builder = self.navigator(builder);
        builder = self.localization(builder);
        builder = self.timezone(builder);
        builder = self.screen(builder);
        builder = self.graphics(builder);
        builder = self.fonts(builder);
        builder = self.media_devices(builder);
        builder = self.geolocation(builder);
        builder = self.proxy(builder);
        builder = self.webrtc(builder);
        builder = self.battery_setting(builder);
        builder = self.connection_setting(builder);
        builder = self.storage_quota_setting(builder);
        builder = self.speech_voices_setting(builder);
        builder = self.bluetooth_setting(builder);
        builder = self.client_hints_setting(builder);
        self.extra_hardware_setting(builder)
    }

    /// Whether the payload's browser and system claim a Chromium user agent.
    fn claims_chromium(&self) -> bool {
        !matches!(
            self.browser_type.as_str(),
            "firefox" | "stealthfox" | "safari" | "mobile_safari"
        ) && parse_os(&self.os_type) != OsType::Ios
    }

    /// `ports`: the natural words block nothing, every other word and a
    /// list block the ports.
    fn blocked_ports(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let text = &self.parameters.flags.ports;
        let listed = &self.parameters.fingerprint.ports;
        let ports = match read(
            "ports",
            text,
            // Map `block` to Random rather than Off because for ports it enables blocking.
            &[
                ("block", Word::Random),
                ("block_all", Word::Random),
                ("stealth", Word::Random),
            ],
            |s| parse_ports(s).is_some(),
        ) {
            Reading::Word(Word::Natural | Word::Off) => Vec::new(),
            Reading::Word(_) => listed.clone(),
            Reading::Literal(list) => parse_ports(list).unwrap_or_default(),
        };
        builder.blocked_ports(ports)
    }

    fn navigator(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "navigator";
        let reading = read(
            key,
            &self.parameters.flags.navigator,
            &[
                ("desktop_chrome", Word::Random),
                ("mobile_safari", Word::Random),
            ],
            is_user_agent,
        );
        let word = word_of(reading);
        let nav = self.parameters.fingerprint.navigator.as_ref();
        let literal_agent = match reading {
            Reading::Literal(agent) => given_text(agent),
            Reading::Word(_) => None,
        };
        let touch = self.parameters.fingerprint.max_touch_points;
        let state = |given| settle(key, word, given, DrawPolicy::Drawable, OffPolicy::Reject);
        let given_only = |given: Option<String>| match word {
            Word::Natural | Word::Off => Spoof::Natural,
            Word::Auto | Word::Random => given.map_or(Spoof::Natural, Spoof::Value),
        };
        builder
            .user_agent(state(
                nav.and_then(|n| given_text(&n.user_agent))
                    .or(literal_agent),
            ))
            .platform(state(nav.and_then(|n| given_text(&n.platform))))
            .hardware_concurrency(settle(
                key,
                word,
                nav.and_then(|n| n.hardware_concurrency),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .device_memory(settle(
                key,
                word,
                nav.and_then(|n| n.device_memory),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .max_touch_points(settle(
                key,
                word,
                touch,
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .vendor(state(None))
            .oscpu(given_only(nav.and_then(|n| given_text(&n.os_cpu))))
    }

    fn localization(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "localization";
        let reading = read(key, &self.parameters.flags.localization, &[], |s| {
            parse_localization(s).is_some()
        });
        let word = word_of(reading);
        let loc = self.parameters.fingerprint.localization.as_ref();
        let literal = match reading {
            Reading::Literal(text) => parse_localization(text),
            Reading::Word(_) => None,
        };
        let state = |given| settle(key, word, given, DrawPolicy::Drawable, OffPolicy::Reject);
        builder
            .locale(state(loc.and_then(|l| given_text(&l.locale)).or_else(
                || literal.as_ref().map(|(locale, ..)| locale.clone()),
            )))
            .languages(state(loc.and_then(|l| given_text(&l.languages)).or_else(
                || literal.as_ref().map(|(_, languages, _)| languages.clone()),
            )))
            .accept_languages(state(
                loc.and_then(|l| given_text(&l.accept_languages))
                    .or_else(|| literal.as_ref().map(|(.., header)| header.clone())),
            ))
    }

    fn timezone(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "timezone";
        let reading = read(key, &self.parameters.flags.timezone, &[], is_zone_name);
        let given = self
            .parameters
            .fingerprint
            .timezone
            .as_ref()
            .and_then(|t| given_text(&t.zone))
            .or_else(|| match reading {
                Reading::Literal(zone) => given_text(zone),
                Reading::Word(_) => None,
            });
        builder.timezone(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Reject,
        ))
    }

    fn screen(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "screen";
        let reading = read(key, &self.parameters.flags.screen, &[], |s| {
            parse_dimensions(s).is_some()
        });
        let word = word_of(reading);
        let section = self.parameters.fingerprint.screen.as_ref();
        let literal = match reading {
            Reading::Literal(text) => parse_dimensions(text),
            Reading::Word(_) => None,
        };
        let size = section
            .map(|s| ScreenSize::new(s.width, s.height))
            .or(literal.map(|(w, h, _)| ScreenSize::new(w, h)));
        builder
            .screen_spoof(settle(
                key,
                word,
                size,
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .pixel_ratio(settle(
                key,
                word,
                section.map(|s| s.pixel_ratio),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
            .color_depth(settle(
                key,
                word,
                literal.map(|(_, _, d)| d),
                DrawPolicy::Drawable,
                OffPolicy::Reject,
            ))
    }

    fn graphics(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "webgl";
        let reading = read(key, &self.parameters.flags.webgl, &[], |s| {
            parse_vendor_renderer(s).is_some()
        });
        let from_section = self.parameters.fingerprint.webgl.as_ref().and_then(|gpu| {
            let webgl = match (given_text(&gpu.vendor), given_text(&gpu.renderer)) {
                (Some(vendor), Some(renderer)) => WebGl::new(vendor, renderer),
                (None, Some(renderer)) => WebGl::renderer_only(renderer),
                (Some(vendor), None) => WebGl::vendor_only(vendor),
                (None, None) => return None,
            };
            Some(
                match (given_text(&gpu.vendor_id), given_text(&gpu.renderer_id)) {
                    (None, None) => webgl,
                    (vendor_id, renderer_id) => webgl.ids(
                        vendor_id.unwrap_or_default(),
                        renderer_id.unwrap_or_default(),
                    ),
                },
            )
        });
        let given = from_section.or_else(|| match reading {
            Reading::Literal(text) => {
                parse_vendor_renderer(text).map(|(vendor, renderer)| WebGl::new(vendor, renderer))
            }
            Reading::Word(_) => None,
        });
        builder.webgl(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Reject,
        ))
    }

    fn fonts(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "fonts";
        let reading = read(
            key,
            &self.parameters.flags.fonts,
            &[("system_only", Word::Random), ("blacklist", Word::Random)],
            |s| parse_font_list(s).is_some(),
        );
        let listed: Vec<String> = self
            .parameters
            .fingerprint
            .fonts
            .iter()
            .filter_map(|font| given_text(font))
            .collect();
        let given = if listed.is_empty() {
            match reading {
                Reading::Literal(text) => parse_font_list(text),
                Reading::Word(_) => None,
            }
        } else {
            Some(listed)
        };
        builder.fonts(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Reject,
        ))
    }

    fn media_devices(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "media_devices";
        let reading = read(key, &self.parameters.flags.media_devices, &[], |s| {
            parse_media_devices(s).is_some()
        });
        let given = match self.parameters.fingerprint.media_devices.as_ref() {
            Some(media) => Some(MediaDevices::counts(
                media.audio_inputs,
                media.audio_outputs,
                media.video_inputs,
            )),
            None => match reading {
                Reading::Literal(text) => parse_media_devices(text),
                Reading::Word(_) => None,
            },
        };
        builder.media_devices(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    /// `geolocation` and `geolocation_popup`. The popup flag was how
    /// the old model said what a request is answered with; now the state of the
    /// setting says it: a position answers, `Off` denies, `Natural` asks. So
    /// `block` denies and `prompt` asks, whatever position the payload holds.
    fn geolocation(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        const DEFAULT_GEOLOCATION_ACCURACY_METERS: f64 = 20.0;
        let key = "geolocation";
        let reading = read(key, &self.parameters.flags.geolocation, &[], |s| {
            parse_coordinates(s).is_some()
        });
        let given = match self.parameters.fingerprint.geolocation.as_ref() {
            Some(geo) => {
                let place = Geolocation::new(geo.latitude, geo.longitude).altitude(geo.altitude);
                Some(if geo.accuracy > 0.0 {
                    place.accuracy(geo.accuracy)
                } else {
                    place
                })
            }
            None => match reading {
                Reading::Literal(text) => parse_coordinates(text).map(|(lat, lon, alt)| {
                    Geolocation::new(lat, lon)
                        .altitude(alt)
                        .accuracy(DEFAULT_GEOLOCATION_ACCURACY_METERS)
                }),
                Reading::Word(_) => None,
            },
        };
        let state = settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        );
        let popup = read(
            "geolocation_popup",
            &self.parameters.flags.geolocation_popup,
            &[("allow", Word::Auto), ("prompt", Word::Natural)],
            |_| false,
        );
        builder.geolocation(match popup {
            Reading::Word(Word::Off) => Spoof::Off,
            Reading::Word(Word::Natural) => Spoof::Natural,
            _ => state,
        })
    }

    /// `proxy`. A proxy cannot be drawn, so the words that draw for
    /// the other keys (`mask`, `custom`, `socks5`, ...) use the proxy the
    /// payload holds, as `auto` does. The words that turn a key off read as
    /// natural, and are logged: no proxy.
    fn proxy(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "proxy";
        let reading = read(
            key,
            &self.parameters.flags.proxy,
            &[
                ("socks5", Word::Random),
                ("http", Word::Random),
                ("https", Word::Random),
                // Map `direct` to Natural because bypassing a proxy uses the browser's own connection.
                ("direct", Word::Natural),
            ],
            |s| parse_proxy_url(s).is_some(),
        );
        let from_payload = self
            .parameters
            .proxy
            .as_ref()
            .map(|p| evasion_fp::ProxyConfig {
                r#type: p.proxy_type.clone(),
                host: p.host.clone(),
                port: p.port,
                username: Some(p.username.clone()).filter(|s| !s.is_empty()),
                password: Some(p.password.clone()).filter(|s| !s.is_empty()),
                save_traffic: p.save_traffic,
            });
        let given = match reading {
            Reading::Literal(url) => parse_proxy_url(url).or(from_payload),
            Reading::Word(_) => from_payload,
        }
        .filter(|proxy| !proxy.host.is_empty());
        builder.proxy(settle(
            key,
            word_of(reading),
            given,
            DrawPolicy::Fixed,
            OffPolicy::Reject,
        ))
    }

    /// `webrtc_policy`: the setting and the IP-handling policy.
    ///
    /// The policy keeps WebRTC from leaking the real address, so every word
    /// but the natural ones passes `disable_non_proxied_udp`; a literal address
    /// passes `default_public_and_private_interfaces`, and `public_only` passes
    /// `default_public_interface_only`.
    fn webrtc(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "webrtc_policy";
        let reading = read(
            key,
            &self.parameters.flags.webrtc_policy,
            &[("public_only", Word::Auto)],
            |s| parse_webrtc_addresses(s).is_some(),
        );
        let word = word_of(reading);
        let text = self
            .parameters
            .flags
            .webrtc_policy
            .trim()
            .to_ascii_lowercase();
        let from_section = self
            .parameters
            .fingerprint
            .webrtc
            .as_ref()
            .filter(|w| !w.public_ip.is_empty())
            .map(|w| WebRtcAddresses {
                public_ip: Some(w.public_ip.clone()),
                local_ip: None,
            });
        let given = match reading {
            Reading::Literal(text) => parse_webrtc_addresses(text),
            Reading::Word(_) => None,
        }
        .or(from_section);
        let policy = match (word, &given) {
            (Word::Natural, _) => None,
            _ if text == "public_only" => Some(WebRtcPolicy::PublicInterfaceOnly),
            (_, Some(_)) => Some(WebRtcPolicy::PublicAndPrivateInterfaces),
            _ => Some(WebRtcPolicy::DisableNonProxiedUdp),
        };
        builder
            .webrtc(settle(
                key,
                word,
                given,
                DrawPolicy::Drawable,
                OffPolicy::Allow,
            ))
            .webrtc_policy(policy)
    }

    fn battery_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "battery";
        let from_section = self.parameters.fingerprint.battery.clone();
        let word = self
            .parameters
            .flags
            .battery
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.battery(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn connection_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "connection";
        let from_section = self.parameters.fingerprint.connection.clone();
        let word = self
            .parameters
            .flags
            .connection
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.connection(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn storage_quota_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "storage_quota";
        let from_section = self.parameters.fingerprint.storage_quota;
        let word = self
            .parameters
            .flags
            .storage_quota
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.storage_quota(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn speech_voices_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "speech_voices";
        let from_section = self.parameters.fingerprint.speech_voices.clone();
        let word = self
            .parameters
            .flags
            .speech_voices
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.speech_voices(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn bluetooth_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "bluetooth";
        let from_section = self.parameters.fingerprint.bluetooth;
        let word = self
            .parameters
            .flags
            .bluetooth
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.bluetooth(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn client_hints_setting(&self, builder: FingerprintBuilder) -> FingerprintBuilder {
        let key = "client_hints";
        let from_section = self.parameters.fingerprint.client_hints.clone();
        let word = self
            .parameters
            .flags
            .client_hints
            .as_deref()
            .and_then(|s| classify(s, &[]))
            .unwrap_or(if from_section.is_some() {
                Word::Auto
            } else {
                Word::Natural
            });
        builder.client_hints(settle(
            key,
            word,
            from_section,
            DrawPolicy::Drawable,
            OffPolicy::Allow,
        ))
    }

    fn extra_hardware_setting(&self, mut builder: FingerprintBuilder) -> FingerprintBuilder {
        let fp = &self.parameters.fingerprint;
        if let Some(layout) = fp.keyboard_layout {
            builder = builder.keyboard_layout(Spoof::Value(layout));
        }
        if let Some(media) = fp.media_features {
            builder = builder.media_features(Spoof::Value(media));
        }
        if let Some(avail) = &fp.avail_screen {
            builder = builder.avail_screen(ScreenSize::new(avail.width, avail.height));
        }
        builder
    }

    /// Builds the base [`BrowserConfig`] and extracted [`Fingerprint`] without attaching
    /// client-layer launch plugins (handled by [`ProfileParams::to_browser_config`]).
    #[doc(hidden)]
    pub fn build_browser_config_parts(
        &self,
        container_url: impl Into<String>,
    ) -> (BrowserConfig, Fingerprint) {
        let mode = match self.automation.to_lowercase().as_str() {
            "playwright" | "puppeteer" => DriverMode::Cdp,
            "selenium" => DriverMode::WebDriver,
            _ if matches!(
                self.browser_type.as_str(),
                "firefox" | "stealthfox" | "safari" | "mobile_safari"
            ) =>
            {
                DriverMode::WebDriver
            }
            _ => DriverMode::Uc,
        };
        let custom_start_urls: Vec<String> =
            self.start_urls().into_iter().map(str::to_owned).collect();
        // What the browser is launched with is what the fingerprint holds, so a
        // `natural` flag or an off word launches nothing of that setting, and a
        // drawn value is the one the evasions claim.
        let fingerprint = self.to_fingerprint();
        let kind = self.browser();
        let mut config = BrowserConfig::default();
        config.session.webdriver_url = Some(container_url.into());
        config.session.mode = Some(mode);
        if kind == Browser::Firefox {
            config.session.bidi = true;
        }
        config.browser = seleniumbase_rs::browser::options::BrowserSettings {
            kind,
            headless: self.is_headless,
            user_agent: fingerprint.user_agent().value().cloned(),
            lang: fingerprint.locale().value().cloned(),
            timezone: fingerprint.timezone().value().cloned(),
            geolocation: fingerprint
                .geolocation()
                .value()
                .map(|geo| (geo.latitude, geo.longitude, geo.accuracy)),
            platform: fingerprint.platform().value().cloned(),
            proxy: seleniumbase_rs::browser::options::ProxySettings {
                server: fingerprint
                    .proxy()
                    .value()
                    .map(evasion_fp::ProxyConfig::to_url),
                ..Default::default()
            },
            user_data_dir: self.user_data_dir().map(std::path::PathBuf::from),
            url: custom_start_urls.first().cloned(),
            mobile: self.os_type == "android" || self.os_type == "ios",
            ad_block: fingerprint
                .proxy()
                .value()
                .is_some_and(|proxy| proxy.save_traffic),
            ..Default::default()
        };
        if kind == Browser::Firefox
            && let Some(tz) = config
                .browser
                .timezone
                .as_deref()
                .map(str::trim)
                .filter(|tz| !tz.is_empty())
            && let Ok(tz_cap) = serde_json::from_value::<
                seleniumbase_rs::browser::options::CapabilityOverrides,
            >(serde_json::json!({
                "moz:firefoxOptions": {
                    "env": {
                        "TZ": tz
                    }
                }
            }))
        {
            config.session.capabilities.merge(&tz_cap);
        }
        for extra in self.extra_args() {
            config.browser.chromium.args.push(extra);
        }

        (config, fingerprint)
    }

    /// Translates the external profile payload into a `BrowserConfig` that
    /// `seleniumbase-rs` can launch.
    ///
    /// Not every anti-detect flag has a direct Selenium/Chrome capability
    /// equivalent. The conversion applies the values that do map cleanly:
    /// browser type, user agent, locale, proxy, and extra command-line flags.
    #[cfg(not(feature = "client"))]
    pub fn to_browser_config(&self, container_url: impl Into<String>) -> BrowserConfig {
        self.build_browser_config_parts(container_url).0
    }

    /// Returns the `Browser` variant inferred from `browser_type`.
    pub fn browser(&self) -> Browser {
        match self.browser_type.as_str() {
            "firefox" | "stealthfox" => Browser::Firefox,
            "safari" | "mobile_safari" => Browser::Safari,
            "edge" => Browser::Edge,
            "brave" => Browser::Brave,
            "opera" => Browser::Opera,
            "vivaldi" => Browser::Vivaldi,
            _ => Browser::Chrome,
        }
    }

    /// The user agent of the payload's fingerprint, when it has one.
    ///
    /// It is the one [`to_fingerprint`](Self::to_fingerprint) builds, so the
    /// `navigator` flag decides: `natural` gives none, and a drawn
    /// user agent is the drawn one.
    pub fn user_agent(&self) -> Option<String> {
        self.to_fingerprint().user_agent().value().cloned()
    }

    /// The locale of the payload's fingerprint, when it has one (see
    /// [`user_agent`](Self::user_agent)).
    pub fn locale(&self) -> Option<String> {
        self.to_fingerprint().locale().value().cloned()
    }

    /// The proxy URL of the payload's fingerprint, when it has one (see
    /// [`user_agent`](Self::user_agent)): none under `proxy: natural`.
    pub fn proxy_string(&self) -> Option<String> {
        self.to_fingerprint()
            .proxy()
            .value()
            .map(evasion_fp::ProxyConfig::to_url)
    }

    /// Per-profile persistent data directory when `storage.is_local` is true.
    ///
    /// The folder is named after `folder_id` with anything but letters,
    /// digits, `-` and `_` replaced, so an id from outside the program cannot
    /// point the directory somewhere else.
    pub fn user_data_dir(&self) -> Option<String> {
        if !self.parameters.storage.is_local {
            return None;
        }
        let folder: String = self
            .folder_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let folder = if folder.is_empty() {
            "default"
        } else {
            &folder
        };
        Some(format!("./profile-data/{folder}"))
    }

    /// The pages to open at start-up: at most five, and only web pages.
    ///
    /// A payload can come from outside the program, so `file:` and other
    /// schemes that reach the machine itself are left out.
    pub fn start_urls(&self) -> Vec<&str> {
        const MAX_START_URLS: usize = 5;
        self.parameters
            .custom_start_urls
            .iter()
            .map(String::as_str)
            .filter(|url| {
                let url = url.trim_start().to_ascii_lowercase();
                let web = url.starts_with("http://")
                    || url.starts_with("https://")
                    || url == "about:blank";
                if !web {
                    tracing::warn!("ignoring a start page that is not a web page");
                }
                web
            })
            .take(MAX_START_URLS)
            .collect()
    }

    /// Additional Chromium command-line flags parsed from `cmd_params`.
    ///
    /// Switches that run programs, load code, open remote control or move
    /// traffic are left out; see
    /// [`permitted_switch`](crate::identity::profile_payloads::switches::permitted_switch).
    pub fn extra_args(&self) -> Vec<String> {
        crate::identity::profile_payloads::switches::switches_to_args(
            self.parameters
                .fingerprint
                .cmd_params
                .params
                .iter()
                .map(|p| (p.flag.as_str(), p.value.as_str())),
        )
    }

    /// Applies runtime fingerprint overrides to an active `BaseCase`.
    ///
    /// This covers screen size and geolocation, which must be set after the
    /// browser session is alive. Both are the fingerprint's own: a `natural`
    /// flag, or `block` or `prompt` for the position, sets nothing.
    #[cfg(feature = "webdriver")]
    pub async fn apply_runtime_overrides(
        &self,
        sb: &mut seleniumbase_rs::BaseCase,
    ) -> Result<(), SeleniumBaseError> {
        let fingerprint = self.to_fingerprint();
        if let Some(screen) = fingerprint.screen().value() {
            sb.set_window_size(screen.width, screen.height).await?;
        }
        if let Some(geo) = fingerprint.geolocation().value() {
            sb.set_geolocation(geo.latitude, geo.longitude, geo.accuracy.unwrap_or(0.0))
                .await?;
        }
        for url in self.start_urls().into_iter().skip(1) {
            sb.open(url).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
