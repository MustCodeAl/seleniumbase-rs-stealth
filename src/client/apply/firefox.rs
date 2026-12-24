//! Firefox-specific launch preferences, `TZ` environment propagation, and WebDriver
//! BiDi runtime emulation override helpers.

use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::browser::options::CapabilityOverrides;
use serde_json::{Map, Value, json};

use crate::client::evasions::pdf_viewer_enabled;
use crate::identity::fingerprint::randomize::gecko_oscpu;
use crate::identity::fingerprint::{
    ColorScheme, Fingerprint, Geolocation, Specimen, Spoof, WebRtcPolicy,
};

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
    let resolved = fp.resolved_mimics_cow();
    let fp = resolved.as_ref();
    if let Some(oscpu) = fp.oscpu().as_str().filter(|s| !s.is_empty()) {
        return Some(oscpu.to_owned());
    }
    if !fp.oscpu().is_off() && fp.browser_type().is_gecko() {
        return gecko_oscpu(fp.os_type()).map(str::to_owned);
    }
    None
}

pub(super) fn firefox_geolocation_state(spoof: &Spoof<Geolocation>) -> Option<bool> {
    match spoof {
        Spoof::Value(_) | Spoof::Mimic(Specimen::Place(_)) => Some(true),
        Spoof::Off => Some(false),
        Spoof::Natural | Spoof::Random | Spoof::Mimic(_) => None,
    }
}

pub(super) struct FirefoxPrefsInput {
    pub(super) disables_pdf_viewer: bool,
    pub(super) user_agent: Option<String>,
    pub(super) accept_languages: Option<String>,
    pub(super) platform: Option<String>,
    pub(super) oscpu: Option<String>,
    pub(super) build_id: Option<String>,
    pub(super) geolocation_state: Option<bool>,
    pub(super) color_scheme: Option<ColorScheme>,
    pub(super) webrtc_policy: Option<WebRtcPolicy>,
}

impl FirefoxPrefsInput {
    pub(super) fn from_fingerprint(fingerprint: &Fingerprint) -> Self {
        let resolved = fingerprint.resolved_mimics_cow();
        let fp = resolved.as_ref();
        Self {
            disables_pdf_viewer: !pdf_viewer_enabled(fp),
            user_agent: fp
                .user_agent()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            accept_languages: fp
                .languages()
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| fp.locale().as_str().filter(|s| !s.is_empty()))
                .map(str::to_owned),
            platform: fp
                .platform()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            oscpu: firefox_oscpu_for_fingerprint(fp),
            build_id: fp
                .build_id()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            geolocation_state: firefox_geolocation_state(fp.geolocation()),
            color_scheme: fp.media_features().value().map(|mf| mf.color_scheme),
            webrtc_policy: fp.policy().webrtc_policy,
        }
    }
}

pub(super) fn populate_firefox_prefs(input: FirefoxPrefsInput, prefs: &mut Map<String, Value>) {
    prefs
        .entry("dom.webdriver.enabled".to_owned())
        .or_insert(Value::Bool(false));
    if input.disables_pdf_viewer {
        prefs
            .entry("pdfjs.disabled".to_owned())
            .or_insert(Value::Bool(true));
    }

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
    pub(super) fn new(
        geolocation: Option<Geolocation>,
        locale: Option<String>,
        timezone: Option<String>,
    ) -> Self {
        Self {
            geolocation,
            locale,
            timezone,
        }
    }

    pub(super) fn from_fingerprint(fingerprint: &Fingerprint) -> Self {
        let resolved = fingerprint.resolved_mimics_cow();
        let fp = resolved.as_ref();
        Self {
            geolocation: fp.geolocation().value().cloned(),
            locale: fp
                .locale()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            timezone: fp
                .timezone()
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        }
    }

    pub(super) fn commands(&self) -> Vec<(&'static str, Value)> {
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

pub(super) fn apply_firefox_tz_env(config: &mut BrowserConfig) {
    if config.browser.kind != Browser::Firefox {
        return;
    }
    let Some(tz) = config
        .browser
        .timezone
        .as_deref()
        .map(str::trim)
        .filter(|tz| !tz.is_empty())
    else {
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
