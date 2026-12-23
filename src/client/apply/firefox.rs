//! Firefox-specific launch preferences, `TZ` environment propagation, and WebDriver
//! BiDi runtime emulation override helpers for [`super::StealthLaunchHook`].

use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::browser::options::CapabilityOverrides;
use seleniumbase_rs::plugin_api::PageHandle;
use serde_json::{Map, Value, json};

use super::{HookPayload, StealthLayer, payload_disables_pdf_viewer};
use crate::identity::fingerprint::randomize::gecko_oscpu;
use crate::identity::fingerprint::{ColorScheme, Fingerprint, Geolocation, Spoof, WebRtcPolicy};

/// Gecko `layout.css.prefers-color-scheme.content-override` value for dark mode.
const FIREFOX_COLOR_SCHEME_DARK: i64 = 0;
/// Gecko `layout.css.prefers-color-scheme.content-override` value for light mode.
const FIREFOX_COLOR_SCHEME_LIGHT: i64 = 1;
/// Gecko `layout.css.prefers-color-scheme.content-override` value for system / no preference.
const FIREFOX_COLOR_SCHEME_SYSTEM: i64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RuntimeOverrideChannel {
    ChromiumCdp,
    FirefoxBidi,
    ScriptOnly,
}

pub(super) fn firefox_oscpu_for_fingerprint(fp: &Fingerprint) -> Option<String> {
    if let Some(oscpu) = fp.oscpu().as_str().filter(|s| !s.is_empty()) {
        return Some(oscpu.to_owned());
    }
    if !fp.oscpu().is_off() && fp.browser_type().is_gecko() {
        return gecko_oscpu(fp.os_type()).map(str::to_owned);
    }
    None
}

fn firefox_geolocation_state(spoof: &Spoof<Geolocation>) -> Option<bool> {
    match spoof {
        Spoof::Value(_) => Some(true),
        Spoof::Off => Some(false),
        Spoof::Natural | Spoof::Random | Spoof::Mimic(_) => None,
    }
}

struct FirefoxPrefsInput {
    user_agent: Option<String>,
    accept_languages: Option<String>,
    platform: Option<String>,
    oscpu: Option<String>,
    build_id: Option<String>,
    geolocation_state: Option<bool>,
    color_scheme: Option<ColorScheme>,
    webrtc_policy: Option<WebRtcPolicy>,
}

impl FirefoxPrefsInput {
    fn from_payload(payload: &HookPayload) -> Self {
        match payload {
            HookPayload::Fingerprint { fingerprint, .. } => Self {
                user_agent: fingerprint
                    .user_agent()
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                accept_languages: fingerprint
                    .languages()
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or_else(|| fingerprint.locale().as_str().filter(|s| !s.is_empty()))
                    .map(str::to_owned),
                platform: fingerprint
                    .platform()
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                oscpu: firefox_oscpu_for_fingerprint(fingerprint),
                build_id: fingerprint
                    .build_id()
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                geolocation_state: firefox_geolocation_state(fingerprint.geolocation()),
                color_scheme: fingerprint
                    .media_features()
                    .value()
                    .map(|mf| mf.color_scheme),
                webrtc_policy: fingerprint.policy().webrtc_policy,
            },
            HookPayload::Layer(layer) => Self {
                user_agent: layer.effective_user_agent(),
                accept_languages: layer.effective_accept_languages(),
                platform: layer.effective_platform(),
                oscpu: layer.effective_oscpu(),
                build_id: layer.effective_build_id(),
                geolocation_state: layer
                    .effective_geolocation_spoof()
                    .and_then(firefox_geolocation_state),
                color_scheme: layer.effective_color_scheme(),
                webrtc_policy: layer.webrtc_policy(),
            },
        }
    }
}

pub(super) fn populate_firefox_prefs(payload: &HookPayload, prefs: &mut Map<String, Value>) {
    prefs
        .entry("dom.webdriver.enabled".to_owned())
        .or_insert(Value::Bool(false));
    if payload_disables_pdf_viewer(payload) {
        prefs
            .entry("pdfjs.disabled".to_owned())
            .or_insert(Value::Bool(true));
    }

    let input = FirefoxPrefsInput::from_payload(payload);
    for (pref_key, value) in [
        ("general.useragent.override", input.user_agent),
        ("general.platform.override", input.platform),
        ("general.oscpu.override", input.oscpu),
        ("general.buildID.override", input.build_id),
        ("intl.accept_languages", input.accept_languages),
    ] {
        if let Some(text) = value {
            prefs
                .entry(pref_key.to_owned())
                .or_insert(Value::String(text));
        }
    }

    match input.geolocation_state {
        Some(true) => {
            prefs
                .entry("geo.enabled".to_owned())
                .or_insert(Value::Bool(true));
            prefs
                .entry("geo.prompt.testing".to_owned())
                .or_insert(Value::Bool(true));
            prefs
                .entry("geo.prompt.testing.allow".to_owned())
                .or_insert(Value::Bool(true));
        }
        Some(false) => {
            prefs
                .entry("geo.enabled".to_owned())
                .or_insert(Value::Bool(false));
        }
        None => {}
    }

    if let Some(scheme) = input.color_scheme {
        let pref_value = match scheme {
            ColorScheme::Dark => FIREFOX_COLOR_SCHEME_DARK,
            ColorScheme::Light => FIREFOX_COLOR_SCHEME_LIGHT,
            ColorScheme::NoPreference => FIREFOX_COLOR_SCHEME_SYSTEM,
        };
        prefs
            .entry("layout.css.prefers-color-scheme.content-override".to_owned())
            .or_insert(Value::from(pref_value));
    }

    if let Some(policy) = input.webrtc_policy {
        match policy {
            WebRtcPolicy::DisableNonProxiedUdp => {
                prefs
                    .entry("media.peerconnection.ice.default_address_only".to_owned())
                    .or_insert(Value::Bool(true));
                prefs
                    .entry("media.peerconnection.ice.proxy_only_if_behind_proxy".to_owned())
                    .or_insert(Value::Bool(true));
            }
            WebRtcPolicy::PublicInterfaceOnly => {
                prefs
                    .entry("media.peerconnection.ice.default_address_only".to_owned())
                    .or_insert(Value::Bool(true));
            }
            WebRtcPolicy::PublicAndPrivateInterfaces => {}
        }
    }
}

pub(super) struct FirefoxBidiInput {
    geolocation: Option<Geolocation>,
    locale: Option<String>,
    timezone: Option<String>,
}

impl FirefoxBidiInput {
    pub(super) fn from_fingerprint(fingerprint: &Fingerprint) -> Self {
        Self {
            geolocation: fingerprint.geolocation().value().cloned(),
            locale: fingerprint
                .locale()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            timezone: fingerprint
                .timezone()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        }
    }

    pub(super) fn from_layer(layer: &StealthLayer) -> Self {
        Self {
            geolocation: layer.effective_geolocation(),
            locale: layer.effective_primary_lang(),
            timezone: layer.effective_timezone(),
        }
    }

    fn commands(&self) -> Vec<(&'static str, Value)> {
        let mut commands = Vec::new();
        if let Some(place) = &self.geolocation {
            let mut coords = json!({
                "latitude": place.latitude,
                "longitude": place.longitude,
                "accuracy": place.accuracy.unwrap_or(100.0),
            });
            if let Some(altitude) = place.altitude {
                coords["altitude"] = json!(altitude);
            }
            commands.push((
                "emulation.setGeolocationOverride",
                json!({ "coordinates": coords }),
            ));
        }
        if let Some(locale) = &self.locale {
            commands.push(("emulation.setLocaleOverride", json!({ "locale": locale })));
        }
        if let Some(timezone) = &self.timezone {
            commands.push((
                "emulation.setTimezoneOverride",
                json!({ "timezone": timezone }),
            ));
        }
        commands
    }
}

pub(super) async fn send_firefox_bidi_overrides(page: &dyn PageHandle, input: &FirefoxBidiInput) {
    for (method, params) in input.commands() {
        if let Err(error) = page.send(method, params).await {
            tracing::debug!(
                method,
                %error,
                "Firefox BiDi emulation override unavailable; keeping launch prefs and init script"
            );
        }
    }
}

pub(super) fn apply_firefox_tz_env(config: &mut BrowserConfig, timezone: Option<&str>) {
    if config.browser.kind != Browser::Firefox {
        return;
    }
    let Some(tz) = timezone.map(str::trim).filter(|tz| !tz.is_empty()) else {
        return;
    };
    let has_explicit_tz = config
        .session
        .capabilities
        .get("moz:firefoxOptions")
        .and_then(|opts| opts.get("env"))
        .and_then(|env| env.get("TZ"))
        .is_some();
    if has_explicit_tz {
        return;
    }
    if let Ok(tz_cap) = serde_json::from_value::<CapabilityOverrides>(json!({
        "moz:firefoxOptions": {
            "env": {
                "TZ": tz
            }
        }
    })) {
        config.session.capabilities.merge(&tz_cap);
    }
}
