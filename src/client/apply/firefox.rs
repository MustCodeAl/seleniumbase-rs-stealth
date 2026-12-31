//! Firefox-specific launch preferences, `TZ` environment propagation, and WebDriver
//! BiDi runtime emulation override helpers.

use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::browser::options::CapabilityOverrides;
use seleniumbase_rs::plugin_api::LaunchSettings;
use serde_json::{Value, json};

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
    pub(super) reduced_motion: Option<bool>,
    pub(super) webrtc_policy: Option<WebRtcPolicy>,
    pub(super) do_not_track: Option<String>,
    pub(super) global_privacy_control: Option<bool>,
}

fn set_firefox_pref_if_absent(launch: &mut LaunchSettings, key: &str, value: Value) {
    if !launch.prefs.contains_key(key) {
        launch.firefox_pref(key, value);
    }
}

pub(super) fn populate_firefox_prefs(input: FirefoxPrefsInput, launch: &mut LaunchSettings) {
    set_firefox_pref_if_absent(launch, "dom.webdriver.enabled", Value::Bool(false));
    if input.disables_pdf_viewer {
        set_firefox_pref_if_absent(launch, "pdfjs.disabled", Value::Bool(true));
    }

    for (pref_key, value) in [
        ("general.useragent.override", input.user_agent),
        ("general.platform.override", input.platform),
        ("general.oscpu.override", input.oscpu),
        ("general.buildID.override", input.build_id),
        ("intl.accept_languages", input.accept_languages),
    ] {
        if let Some(text) = value {
            set_firefox_pref_if_absent(launch, pref_key, Value::String(text));
        }
    }

    match input.geolocation_state {
        Some(true) => {
            set_firefox_pref_if_absent(launch, "geo.enabled", Value::Bool(true));
            set_firefox_pref_if_absent(launch, "geo.prompt.testing", Value::Bool(true));
            set_firefox_pref_if_absent(launch, "geo.prompt.testing.allow", Value::Bool(true));
        }
        Some(false) => {
            set_firefox_pref_if_absent(launch, "geo.enabled", Value::Bool(false));
        }
        None => {}
    }

    if let Some(scheme) = input.color_scheme {
        let pref_value = match scheme {
            ColorScheme::Dark => FIREFOX_COLOR_SCHEME_DARK,
            ColorScheme::Light => FIREFOX_COLOR_SCHEME_LIGHT,
            ColorScheme::NoPreference => FIREFOX_COLOR_SCHEME_SYSTEM,
        };
        set_firefox_pref_if_absent(
            launch,
            "layout.css.prefers-color-scheme.content-override",
            Value::from(pref_value),
        );
    }

    if let Some(policy) = input.webrtc_policy {
        match policy {
            WebRtcPolicy::DisableNonProxiedUdp => {
                set_firefox_pref_if_absent(
                    launch,
                    "media.peerconnection.ice.default_address_only",
                    Value::Bool(true),
                );
                set_firefox_pref_if_absent(
                    launch,
                    "media.peerconnection.ice.proxy_only_if_behind_proxy",
                    Value::Bool(true),
                );
            }
            WebRtcPolicy::PublicInterfaceOnly => {
                set_firefox_pref_if_absent(
                    launch,
                    "media.peerconnection.ice.default_address_only",
                    Value::Bool(true),
                );
            }
            WebRtcPolicy::PublicAndPrivateInterfaces => {}
        }
    }

    if let Some(reduced) = input.reduced_motion {
        set_firefox_pref_if_absent(
            launch,
            "ui.prefersReducedMotion",
            Value::from(i64::from(reduced)),
        );
    }

    if let Some(dnt) = input.do_not_track.as_deref()
        && matches!(dnt, "1" | "0")
    {
        set_firefox_pref_if_absent(
            launch,
            "privacy.donottrackheader.enabled",
            Value::Bool(dnt == "1"),
        );
    }

    if let Some(gpc) = input.global_privacy_control {
        set_firefox_pref_if_absent(
            launch,
            "privacy.globalprivacycontrol.enabled",
            Value::Bool(gpc),
        );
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
