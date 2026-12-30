use serde::{Deserialize, Serialize};

use crate::identity::fingerprint::{
    BatteryProfile, ClientHints, ConnectionProfile, KeyboardLayout, MediaFeatures, SpeechVoice,
};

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
/// settings and the [`StealthPolicy`](crate::identity::fingerprint::StealthPolicy) of a [`Fingerprint`](crate::identity::fingerprint::Fingerprint).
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
/// into a [`Fingerprint`](crate::identity::fingerprint::Fingerprint).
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
/// into the [`ProxyConfig`](crate::identity::fingerprint::ProxyConfig) of a [`Fingerprint`](crate::identity::fingerprint::Fingerprint).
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
