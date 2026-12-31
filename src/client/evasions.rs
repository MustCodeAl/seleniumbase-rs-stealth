//! JavaScript anti-detection / fingerprint spoofing payloads.
//!
//! The functions in this module build self-contained IIFE scripts from a
//! [`Fingerprint`]. The returned
//! strings are suitable for:
//!
//! * `Page.addScriptToEvaluateOnNewDocument` via CDP (injected before any page
//!   JavaScript runs),
//! * `Page.evaluate` after navigation (rustwright / Playwright-compatible
//!   mode), or
//! * execution by a WebDriver `BrowserSession` helper (with feature `webdriver`).
//!
//! The evasions operate at the prototype and protocol layers to maintain coherent
//! browser surfaces and strip automation markers.

use std::collections::HashMap;

use base64::Engine;

use crate::client::providers::{EvasionContext, cached_default_registry, omit_for_session};
use crate::identity::fingerprint::profile::DEFAULT_MOBILE_TOUCH_POINTS;
use crate::identity::fingerprint::randomize::{
    PRESET_CHROMIUM_MAJOR, PRESET_OPERA_MAJOR, brave_hints, chromium_hints, edge_hints,
    opera_hints, vivaldi_hints,
};
use crate::identity::fingerprint::{
    BrandVersion, BrowserBrand, Dimension, Fingerprint, Http3Policy, OsType, TASKBAR_HEIGHT,
    WebRtcPolicy,
};
use crate::identity::ua::UserAgentInfo;

/// Generates a single combined bootstrap script for the given fingerprint.
///
/// This delegates to the [provider registry](crate::client::providers), which
/// assembles every applicable [`EvasionProvider`](crate::client::providers::EvasionProvider)
/// in priority order. The returned script is wrapped in an IIFE and modifies
/// prototype-level properties so spoofed values survive `getOwnPropertyNames`
/// scans and re-define attempts by page scripts.
///
/// This is the script for a browser that lacks `navigator.plugins`, `mimeTypes`
/// and `navigator.connection`, since it spoofs them. A session that drives a
/// real Chrome should use [`session_script`], which leaves them to the browser.
pub fn bootstrap_script(fp: &Fingerprint) -> String {
    let resolved = fp.resolved_mimics_cow();
    cached_default_registry().bootstrap(&EvasionContext::new(resolved.as_ref()))
}

/// The script a session that drives a real Chrome runs before any page script.
///
/// For desktop Chromium personas this omits `navigator.plugins` and
/// `navigator.connection` (unless explicitly configured or disabled), letting
/// Chrome supply its own native values. Mobile and non-Chromium/iOS personas
/// retain `plugins` and/or `connection` masking so Chrome's desktop PDF
/// plugins and `navigator.connection` never leak into them.
#[must_use]
pub fn session_script(fp: &Fingerprint) -> String {
    let resolved = fp.resolved_mimics_cow();
    let resolved_fp = resolved.as_ref();
    cached_default_registry().bootstrap_filtered(&EvasionContext::new(resolved_fp), |name| {
        !omit_for_session(resolved_fp, name)
    })
}

/// Returns a script that scrubs `cdc_` / webdriver markers from `window` and
/// the prototype chain. Run inline on every navigation for WebDriver sessions.
pub fn cdc_scrub() -> String {
    "(() => {
  const re = /^[a-z]{3}_[a-zA-Z0-9]{22}_.*/;
  function scrub(obj) {
    if (!obj) return;
    Object.getOwnPropertyNames(obj).forEach(key => {
      if (re.test(key)) {
        try { delete obj[key]; } catch (e) {}
      }
    });
  }
  let o = window;
  while (o) {
    scrub(o);
    o = Object.getPrototypeOf(o);
  }
})();"
        .to_owned()
}

#[cfg(test)]
use crate::identity::profile_payloads::switches::{FORBIDDEN_SWITCHES, PERMITTED_SWITCHES};
pub use crate::identity::profile_payloads::switches::{permitted_switch, switches_to_args};

/// The height Chrome's tab strip and toolbar take from a maximized window on
/// `os`, in CSS pixels, without a bookmarks bar. A phone's browser has none.
pub(crate) const fn browser_frame_height(os: OsType) -> u32 {
    match os {
        OsType::Windows => 87,
        OsType::Macos => 80,
        OsType::Linux => 85,
        OsType::Android | OsType::Ios => 0,
    }
}

/// The window a launch gives `fp`, or `None` when the fingerprint has no screen.
///
/// A phone's window is its screen. A desktop's is a maximized browser window:
/// the screen's width and the available height less the browser's frame (tab
/// strip and toolbar), so the page never fills the whole screen, which no
/// headed desktop browser shows. The available height is the fingerprint's
/// `avail_screen`, else the screen less a taskbar.
pub fn window_size(fp: &Fingerprint) -> Option<(u32, u32)> {
    let resolved = fp.resolved_mimics_cow();
    let fp = resolved.as_ref();
    let screen = fp.screen().value()?;
    let os = fp.os_type();
    if os.is_mobile() {
        return Some((screen.width, screen.height));
    }
    let available = fp.avail_screen().value().map_or_else(
        || screen.height.saturating_sub(TASKBAR_HEIGHT),
        |avail| avail.height,
    );
    Some((
        screen.width,
        available.saturating_sub(browser_frame_height(os)),
    ))
}

/// Whether the persona's browser has a PDF viewer: `navigator.pdfViewerEnabled`
/// and the five PDF entries of `navigator.plugins`. A phone persona's has not,
/// as Chrome on Android lists no plugins; every other persona's has.
#[must_use]
pub fn pdf_viewer_enabled(fp: &Fingerprint) -> bool {
    !(fp.os_type().is_mobile() && fp.is_masked(Dimension::Navigator))
}

/// Returns Chromium command-line arguments derived from a fingerprint.
pub fn launch_args(fp: &Fingerprint) -> Vec<String> {
    let resolved = fp.resolved_mimics_cow();
    let fp = resolved.as_ref();
    let mut args = vec![
        "--disable-blink-features=AutomationControlled".to_owned(),
        "--disable-infobars".to_owned(),
        "--test-type".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--no-first-run".to_owned(),
        "--no-service-autorun".to_owned(),
        "--no-pings".to_owned(),
        "--homepage=about:blank".to_owned(),
        "--disable-background-timer-throttling".to_owned(),
        "--disable-backgrounding-occluded-windows".to_owned(),
        "--disable-renderer-backgrounding".to_owned(),
        "--disable-popup-blocking".to_owned(),
        "--disable-translate".to_owned(),
        "--disable-search-engine-choice-screen".to_owned(),
        "--enable-unsafe-extension-debugging".to_owned(),
        "--password-store=basic".to_owned(),
        "--profile-directory=Default".to_owned(),
        "--safebrowsing-disable-download-protection".to_owned(),
        "--disable-client-side-phishing-detection".to_owned(),
        "--disable-single-click-autofill".to_owned(),
        "--disable-password-generation".to_owned(),
        "--disable-save-password-bubble".to_owned(),
        "--simulate-outdated-no-au=\"Tue, 31 Dec 2099 23:59:59 GMT\"".to_owned(),
        "--disable-features=IsolateOrigins,site-per-process,Translate,InsecureDownloadWarnings,DownloadBubble,DownloadBubbleV2,OptimizationTargetPrediction,OptimizationGuideModelDownloading,SafeBrowsingEnhancedProtection,PrivacySandboxSettings4,AutofillEnableAccountWalletStorage".to_owned(),
    ];

    // Sandbox flags are required for Docker / CI environments and avoid setuid
    // failures on some Linux distributions. They weaken the browser and show an
    // infobar, so they are passed only on Linux, as `StealthOptions` passes
    // them; elsewhere the sandbox starts.
    if cfg!(target_os = "linux") {
        args.push("--no-sandbox".to_owned());
        args.push("--disable-setuid-sandbox".to_owned());
    }
    args.push("--disable-dev-shm-usage".to_owned());

    if let Some(ua) = fp.user_agent().value() {
        args.push(format!("--user-agent={ua}"));
    }

    if let Some(locale) = fp.locale().value() {
        args.push(format!("--lang={locale}"));
    }

    if let Some((width, height)) = window_size(fp) {
        args.push(format!("--window-size={width},{height}"));
    }

    if fp.is_masked(Dimension::WebRtc) {
        let policy = fp.policy().webrtc_policy.unwrap_or_default();
        args.push(format!(
            "--force-webrtc-ip-handling-policy={}",
            webrtc_policy_value(policy)
        ));
    }

    if let Some(proxy) = fp.proxy().value() {
        args.push(format!("--proxy-server={}", proxy.to_url()));
    }

    match fp.policy().quic {
        Http3Policy::Disabled => args.push("--disable-quic".to_owned()),
        Http3Policy::Prefer | Http3Policy::Force => args.push("--enable-quic".to_owned()),
        Http3Policy::Auto => {}
    }

    args.extend(switches_to_args(
        fp.cmd_params()
            .iter()
            .map(|(f, v)| (f.as_str(), v.as_str())),
    ));

    args
}

/// The value of Chrome's `--force-webrtc-ip-handling-policy` for `policy`.
fn webrtc_policy_value(policy: WebRtcPolicy) -> &'static str {
    match policy {
        WebRtcPolicy::DisableNonProxiedUdp => "disable_non_proxied_udp",
        WebRtcPolicy::PublicInterfaceOnly => "default_public_interface_only",
        WebRtcPolicy::PublicAndPrivateInterfaces => "default_public_and_private_interfaces",
    }
}

const EXTRA_HTTP_HEADERS_CDP_METHOD: &str = "Network.setExtraHTTPHeaders";

/// The command that would add a `Proxy-Authorization` header to every request.
///
/// The raw overrides contain it for a fingerprint whose proxy
/// has a user name and a password. A header added this way goes to every site
/// the browser visits, which hands the proxy's login to the sites; the proxy is
/// answered through its own challenge instead. [`safe_cdp_overrides`] leaves it
/// out.
pub const CREDENTIAL_HEADER_METHOD: &str = EXTRA_HTTP_HEADERS_CDP_METHOD;

/// The overrides for a fingerprint that are safe to send to a browser, in
/// the order of their command names.
///
/// Both ways of giving a browser a fingerprint, the pure CDP engine and the
/// WebDriver session, send these and never the raw overrides. The map has no
/// order; sorting makes the commands, and so any trace of them, the same on
/// every run.
pub fn safe_cdp_overrides(fp: &Fingerprint) -> Vec<(String, serde_json::Value)> {
    let mut overrides: Vec<(String, serde_json::Value)> = raw_overrides(fp)
        .into_iter()
        .filter(|(method, _)| method != CREDENTIAL_HEADER_METHOD)
        .collect();
    overrides.sort_by(|a, b| a.0.cmp(&b.0));
    overrides
}

/// Every override the fingerprint asks for, the proxy header included.
pub(crate) fn raw_overrides(fp: &Fingerprint) -> HashMap<String, serde_json::Value> {
    let resolved = fp.resolved_mimics_cow();
    let fp = resolved.as_ref();
    let mut map = HashMap::new();
    insert_display_and_input_overrides(fp, &mut map);
    insert_identity_and_locale_overrides(fp, &mut map);
    insert_permission_and_network_overrides(fp, &mut map);
    map
}

fn insert_display_and_input_overrides(
    fp: &Fingerprint,
    map: &mut HashMap<String, serde_json::Value>,
) {
    if let Some(place) = fp.geolocation().value() {
        map.insert(
            "Emulation.setGeolocationOverride".to_owned(),
            serde_json::json!({
                "latitude": place.latitude,
                "longitude": place.longitude,
                "accuracy": place.accuracy.unwrap_or(100.0),
                "altitude": place.altitude.unwrap_or(0.0),
            }),
        );
    }

    if let Some(size) = fp.screen().value() {
        // A phone is a phone-sized page: its viewport is its screen. A desktop
        // persona keeps the viewport its window has: the viewport fields are `0`,
        // which the protocol reads as "no override", and the screen goes in
        // `screenWidth` and `screenHeight`, so the browser itself reports
        // `screen.width` and `screen.height`.
        let mobile = fp.os_type().is_mobile();
        let (width, height) = if mobile {
            (size.width, size.height)
        } else {
            (0, 0)
        };
        map.insert(
            "Emulation.setDeviceMetricsOverride".to_owned(),
            serde_json::json!({
                "width": width,
                "height": height,
                "screenWidth": size.width,
                "screenHeight": size.height,
                "deviceScaleFactor": fp.pixel_ratio().value().copied().unwrap_or(1.0),
                "mobile": mobile,
            }),
        );
    }

    if fp.os_type().is_mobile() && fp.is_masked(Dimension::Navigator) {
        let points = fp
            .max_touch_points()
            .value()
            .copied()
            .filter(|points| *points > 0)
            .unwrap_or(DEFAULT_MOBILE_TOUCH_POINTS);
        map.insert(
            "Emulation.setTouchEmulationEnabled".to_owned(),
            serde_json::json!({ "enabled": true, "maxTouchPoints": points }),
        );
    }

    if let Some(features) = fp.media_features().value() {
        map.insert(
            "Emulation.setEmulatedMedia".to_owned(),
            serde_json::json!({ "features": features.emulated() }),
        );
    }
}

fn insert_identity_and_locale_overrides(
    fp: &Fingerprint,
    map: &mut HashMap<String, serde_json::Value>,
) {
    if let Some(ua) = fp.user_agent().value() {
        let platform = fp
            .platform()
            .value()
            .cloned()
            .unwrap_or_else(|| fp.os_type().platform().to_owned());
        let mut ua_override = serde_json::json!({
            "userAgent": ua,
            "platform": platform,
        });
        if let Some(accept_language) = accept_language_of(fp) {
            ua_override["acceptLanguage"] = serde_json::Value::String(accept_language);
        }
        if let Some(meta) = build_user_agent_metadata(fp, ua) {
            ua_override["userAgentMetadata"] = meta;
        }
        map.insert("Network.setUserAgentOverride".to_owned(), ua_override);
    }

    if let Some(locale) = fp.locale().value() {
        map.insert(
            "Emulation.setLocaleOverride".to_owned(),
            serde_json::json!({ "locale": locale }),
        );
    }

    if let Some(cores) = fp.hardware_concurrency().value() {
        map.insert(
            "Emulation.setHardwareConcurrencyOverride".to_owned(),
            serde_json::json!({ "hardwareConcurrency": cores }),
        );
    }

    if let Some(tz) = fp.timezone().value() {
        map.insert(
            "Emulation.setTimezoneOverride".to_owned(),
            serde_json::json!({ "timezoneId": tz }),
        );
    }
}

fn insert_permission_and_network_overrides(
    fp: &Fingerprint,
    map: &mut HashMap<String, serde_json::Value>,
) {
    // The geolocation override only delivers its position to a page that may
    // ask for it; with the popup allowed nobody is there to press "Allow", so
    // the permission is granted up front.
    let mut permissions: Vec<&str> = Vec::new();
    if fp.geolocation().is_value() {
        permissions.push("geolocation");
    }
    if fp.policy().grant_permissions {
        permissions.extend([
            "notifications",
            "midi",
            "midiSysex",
            "clipboardReadWrite",
            "clipboardSanitizedWrite",
            "paymentHandler",
            "backgroundSync",
            "idleDetection",
            "webAppInstallation",
        ]);
    }
    if !permissions.is_empty() {
        map.insert(
            "Browser.grantPermissions".to_owned(),
            serde_json::json!({ "permissions": permissions }),
        );
    }

    let mut blocked: Vec<String> = Vec::new();
    if fp.is_masked(Dimension::Trackers) {
        blocked.extend(fp.tracker_hosts().iter().map(|h| format!("*{h}*")));
    }
    blocked.extend(blocked_port_patterns(fp));
    if !blocked.is_empty() {
        map.insert(
            "Network.setBlockedURLs".to_owned(),
            serde_json::json!({ "urls": blocked }),
        );
    }

    if fp.policy().disable_csp {
        map.insert(
            "Page.setBypassCSP".to_owned(),
            serde_json::json!({ "enabled": true }),
        );
    }

    if fp.is_masked(Dimension::Headless) {
        map.insert(
            "Emulation.setFocusEmulationEnabled".to_owned(),
            serde_json::json!({ "enabled": true }),
        );
    }

    if let Some(proxy) = fp.proxy().value()
        && proxy.username.is_some()
        && proxy.password.is_some()
    {
        let creds = format!(
            "{}:{}",
            proxy.username.as_deref().unwrap_or_default(),
            proxy.password.as_deref().unwrap_or_default()
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(creds);
        map.insert(
            "Network.setExtraHTTPHeaders".to_owned(),
            serde_json::json!({ "headers": { "Proxy-Authorization": format!("Basic {encoded}") } }),
        );
    }
}

/// The `Accept-Language` header the user agent override carries.
///
/// The header belongs to the localization, not to the user agent: it is sent
/// only when the fingerprint gives an `Accept-Language` or a locale.
fn accept_language_of(fp: &Fingerprint) -> Option<String> {
    fp.accept_languages()
        .value()
        .or_else(|| fp.locale().value())
        .cloned()
}

/// The loopback names a blocked port is refused on.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// `Network.setBlockedURLs` patterns that refuse the fingerprint's blocked
/// ports on every loopback name, so a page cannot probe local services (or the
/// browser's own debugging port) through them. Empty when the policy blocks
/// no port.
fn blocked_port_patterns(fp: &Fingerprint) -> Vec<String> {
    fp.policy()
        .blocked_ports
        .iter()
        .flat_map(|port| {
            LOOPBACK_HOSTS
                .iter()
                .map(move |host| format!("*://{host}:{port}/*"))
        })
        .collect()
}

/// Builds a `userAgentMetadata` object for `Network.setUserAgentOverride` from
/// the fingerprint. This populates Client Hints at the browser level so page
/// scripts see consistent brands/platform/architecture without a JS patch.
///
/// Returns `None` when Client Hints are explicitly disabled. When the
/// fingerprint carries no explicit Client Hints, derives Chrome-shaped platform
/// strings (`Windows`/`Android`, distinct from `navigator.platform`) and
/// version metadata from the OS and user agent (using Safari's `Version/` tag
/// for non-Chromium browsers).
fn build_user_agent_metadata(fp: &Fingerprint, ua: &str) -> Option<serde_json::Value> {
    if fp.client_hints().is_off() {
        return None;
    }
    if let Some(ch) = fp.client_hints().value() {
        let mut metadata = serde_json::json!({
            "brands": brand_list(&ch.brands),
            "fullVersion": ch.ua_full_version,
            "platform": ch.platform,
            "platformVersion": ch.platform_version,
            "architecture": ch.architecture,
            "bitness": ch.bitness,
            "model": ch.model,
            "mobile": ch.mobile,
            "wow64": ch.wow64,
        });
        if !ch.full_version_list.is_empty() {
            metadata["fullVersionList"] = brand_list(&ch.full_version_list);
        }
        if !ch.form_factors.is_empty() {
            metadata["formFactors"] = serde_json::json!(ch.form_factors);
        }
        return Some(metadata);
    }

    let platform = client_hints_platform(fp.os_type());
    let (arch, bitness, platform_version, model, wow64) = match fp.os_type() {
        OsType::Windows => (
            "x86",
            "64",
            "10.0.0",
            "",
            fp.platform().as_str() == Some("Win64"),
        ),
        OsType::Macos => ("arm", "64", "27.0.1", "", false),
        OsType::Linux => ("x86", "64", "", "", false),
        OsType::Android => ("", "", "14.0.0", "Pixel 7", false),
        OsType::Ios => ("arm", "64", "26.0", "iPhone", false),
    };
    let parsed = UserAgentInfo::parse(ua);
    let (brands, full_version_list, full_version) = if parsed.is_chromium_family() {
        let major = fp
            .core_version()
            .or_else(|| parsed.chromium_major())
            .or_else(|| parsed.major())
            .unwrap_or(PRESET_CHROMIUM_MAJOR);
        let effective_brand = match parsed.brand {
            Some(BrowserBrand::Edge | BrowserBrand::Opera | BrowserBrand::Vivaldi) => {
                parsed.brand.unwrap_or_else(|| fp.browser_brand())
            }
            _ => fp.browser_brand(),
        };
        let hints = match effective_brand {
            BrowserBrand::Edge => edge_hints(major),
            BrowserBrand::Brave => brave_hints(major),
            BrowserBrand::Opera => {
                let opera_major = parsed.opera_major().unwrap_or(PRESET_OPERA_MAJOR);
                opera_hints(major, opera_major)
            }
            BrowserBrand::Vivaldi => vivaldi_hints(major),
            _ => chromium_hints(major),
        };
        (
            brand_list(&hints.brands),
            brand_list(&hints.full_version_list),
            hints.ua_full_version,
        )
    } else if parsed.brand == Some(BrowserBrand::Safari) {
        let version = UserAgentInfo::raw_version_after(ua, "Version/")
            .unwrap_or_else(|| format!("{PRESET_CHROMIUM_MAJOR}.0.0.0"));
        let major =
            UserAgentInfo::parse_version(&version).map_or(PRESET_CHROMIUM_MAJOR, |ver| ver.major);
        (
            serde_json::json!([{"brand": "Safari", "version": major.to_string()}]),
            serde_json::json!([{"brand": "Safari", "version": version.clone()}]),
            version,
        )
    } else {
        return None;
    };
    let form_factors = if fp.os_type().is_mobile() {
        serde_json::json!(["Mobile"])
    } else {
        serde_json::json!(["Desktop"])
    };
    Some(serde_json::json!({
        "brands": brands,
        "fullVersionList": full_version_list,
        "fullVersion": full_version,
        "platform": platform,
        "platformVersion": platform_version,
        "architecture": arch,
        "bitness": bitness,
        "model": model,
        "mobile": fp.os_type().is_mobile(),
        "wow64": wow64,
        "formFactors": form_factors,
    }))
}

/// A brand list in the shape `Emulation.UserAgentMetadata` takes.
fn brand_list(brands: &[BrandVersion]) -> serde_json::Value {
    brands
        .iter()
        .map(|b| serde_json::json!({"brand": b.brand.clone(), "version": b.version.clone()}))
        .collect()
}

/// The platform name Client Hints report for `os` (`Sec-CH-UA-Platform`).
fn client_hints_platform(os: OsType) -> &'static str {
    match os {
        OsType::Windows => "Windows",
        OsType::Macos => "macOS",
        OsType::Linux => "Linux",
        OsType::Android => "Android",
        OsType::Ios => "iOS",
    }
}

#[cfg(test)]
fn version_after(ua: &str, product: &str) -> Option<String> {
    UserAgentInfo::raw_version_after(ua, product)
}

#[cfg(test)]
fn major_of(version: &str) -> Option<u32> {
    UserAgentInfo::parse_version(version).map(|ver| ver.major)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::fingerprint::{FingerprintBuilder, Spoof};

    fn built(builder: FingerprintBuilder) -> Fingerprint {
        builder.build().expect("the builder builds")
    }

    /// `fp` with these changes.
    fn changed(
        fp: &Fingerprint,
        change: impl FnOnce(FingerprintBuilder) -> FingerprintBuilder,
    ) -> Fingerprint {
        built(change(fp.to_builder()))
    }

    fn user_agent_of(fp: &Fingerprint) -> String {
        fp.user_agent().as_str().expect("a user agent").to_owned()
    }

    #[test]
    fn bootstrap_includes_webdriver_evasion() {
        let fp = Fingerprint::windows_desktop();
        let script = bootstrap_script(&fp);
        assert!(script.contains("webdriver"));
        assert!(script.contains("Google Inc. (NVIDIA)"));
        assert!(script.contains("1920"));
    }

    #[test]
    fn launch_args_include_stealth_flags() {
        let fp = Fingerprint::windows_desktop();
        let args = launch_args(&fp);
        assert!(args.iter().any(|a| a.contains("AutomationControlled")));
        assert!(args.iter().any(|a| a.starts_with("--user-agent=")));
        assert!(args.iter().any(|a| a.starts_with("--window-size=")));
    }

    #[test]
    fn payload_switches_that_run_programs_are_refused() {
        let args = switches_to_args([
            ("renderer-cmd-prefix", "/bin/sh -c evil"),
            ("RENDERER-CMD-PREFIX", "x"),
            ("load-extension", "/tmp/ext"),
            ("proxy-server", "http://elsewhere"),
            ("user-data-dir", "/tmp/x"),
            ("--lang", "de"),
            ("two words", ""),
            ("force-color-profile", "srgb\n--no-sandbox"),
            ("lang", "de-DE"),
            ("disable-quic", ""),
        ]);
        assert_eq!(args, vec!["--disable-quic", "--lang=de-DE"]);
    }

    #[test]
    fn payload_switches_come_out_in_a_fixed_order() {
        let first = switches_to_args([("mute-audio", ""), ("disable-quic", ""), ("lang", "de")]);
        let second = switches_to_args([("lang", "de"), ("disable-quic", ""), ("mute-audio", "")]);
        assert_eq!(first, second);
        assert_eq!(first, vec!["--disable-quic", "--lang=de", "--mute-audio"]);
    }

    #[test]
    fn payload_switches_outside_the_allowlist_are_refused() {
        for name in [
            "remote-allow-origins",
            "disable-web-security",
            "allow-file-access-from-files",
            "unsafely-treat-insecure-origin-as-secure",
            "disable-site-isolation-trials",
            "enable-logging",
            "log-file",
            "proxy-bypass-list",
            "proxy-auto-detect",
            "headless",
            "homepage",
            "no-sandbox",
            "some-switch-nobody-reviewed",
            "LANG",
        ] {
            assert!(!permitted_switch(name, "x"), "`{name}` must be refused");
        }
        for name in [
            "lang",
            "user-agent",
            "window-size",
            "force-device-scale-factor",
            "disable-features",
            "force-webrtc-ip-handling-policy",
            "disable-quic",
            "mute-audio",
        ] {
            assert!(
                permitted_switch(name, "x"),
                "`{name}` shapes the fingerprint"
            );
        }
        assert!(
            !FORBIDDEN_SWITCHES
                .iter()
                .any(|name| PERMITTED_SWITCHES.contains(name)),
            "a switch cannot be both refused and permitted"
        );
    }

    #[test]
    fn cdp_overrides_contain_screen_and_geo() {
        let fp = built(
            Fingerprint::builder()
                .screen(1920, 1080)
                .geolocation((40.0, -74.0)),
        );
        let map = raw_overrides(&fp);
        assert!(map.contains_key("Emulation.setDeviceMetricsOverride"));
        assert!(map.contains_key("Emulation.setGeolocationOverride"));
    }

    #[test]
    fn a_desktop_window_is_the_available_screen_less_the_browser_frame() {
        assert_eq!(
            window_size(&Fingerprint::windows_desktop()),
            Some((1920, 953))
        );
        assert_eq!(
            window_size(&Fingerprint::macos_desktop()),
            Some((1920, 960))
        );
        let fp = built(
            Fingerprint::builder()
                .os_type(OsType::Windows)
                .screen(2560, 1440)
                .avail_screen((2560, 1400)),
        );
        assert_eq!(window_size(&fp), Some((2560, 1313)));
        assert!(
            launch_args(&Fingerprint::windows_desktop())
                .contains(&"--window-size=1920,953".to_owned()),
            "the launch writes the same window"
        );
    }

    #[test]
    fn a_phone_window_is_its_screen() {
        let phone = Fingerprint::android_mobile();
        let screen = phone.screen().value().expect("a phone has a screen");
        let size = (screen.width, screen.height);

        assert_eq!(window_size(&phone), Some(size));
        assert!(launch_args(&phone).contains(&format!("--window-size={},{}", size.0, size.1)));
    }

    #[test]
    fn a_fingerprint_without_a_screen_gives_no_window() {
        assert_eq!(window_size(&built(Fingerprint::builder())), None);
    }

    #[test]
    fn the_core_count_is_also_a_protocol_override() {
        let map = raw_overrides(&Fingerprint::windows_desktop());
        assert_eq!(
            map.get("Emulation.setHardwareConcurrencyOverride"),
            Some(&serde_json::json!({ "hardwareConcurrency": 8 })),
            "the Windows preset's eight cores are sent as a command"
        );

        let none = raw_overrides(&built(Fingerprint::builder()));
        assert!(
            !none.contains_key("Emulation.setHardwareConcurrencyOverride"),
            "a fingerprint that sets no core count sends none"
        );
    }

    /// The names in the `Browser.grantPermissions` override, if there is one.
    fn granted(fp: &Fingerprint) -> Option<Vec<String>> {
        let map = raw_overrides(fp);
        let params = map.get("Browser.grantPermissions")?;
        Some(
            params["permissions"]
                .as_array()?
                .iter()
                .filter_map(|name| name.as_str().map(str::to_owned))
                .collect(),
        )
    }

    /// The URL patterns in the `Network.setBlockedURLs` override, if any.
    fn blocked_urls(fp: &Fingerprint) -> Option<Vec<String>> {
        let map = raw_overrides(fp);
        let params = map.get("Network.setBlockedURLs")?;
        Some(
            params["urls"]
                .as_array()?
                .iter()
                .filter_map(|url| url.as_str().map(str::to_owned))
                .collect(),
        )
    }

    #[test]
    fn blocked_ports_are_refused_on_every_loopback_name() {
        let fp = built(Fingerprint::builder().blocked_ports(vec![9222, 8080]));
        let urls = blocked_urls(&fp).expect("a block list");
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            for port in [9222, 8080] {
                let pattern = format!("*://{host}:{port}/*");
                assert!(urls.contains(&pattern), "{pattern} in {urls:?}");
            }
        }
        assert_eq!(urls.len(), 6, "{urls:?}");
    }

    #[test]
    fn blocked_ports_and_trackers_share_one_command() {
        let fp = built(
            Fingerprint::builder()
                .blocked_ports(vec![9222])
                .block_trackers(true),
        );
        let urls = blocked_urls(&fp).expect("a block list");
        assert!(
            urls.contains(&"*://localhost:9222/*".to_owned()),
            "{urls:?}"
        );
        assert!(urls.contains(&"*doubleclick.net*".to_owned()), "{urls:?}");
    }

    #[test]
    fn no_blocked_ports_block_nothing() {
        let fp = built(Fingerprint::builder().blocked_ports(vec![9222]));
        let cleared = changed(&fp, |b| b.blocked_ports(Vec::new()));
        assert_eq!(blocked_urls(&cleared), None);
        assert_eq!(blocked_urls(&Fingerprint::default()), None);
    }

    #[test]
    fn a_position_grants_the_geolocation_permission() {
        let fp = built(Fingerprint::builder().geolocation((40.0, -74.0)));
        assert_eq!(granted(&fp), Some(vec!["geolocation".to_owned()]));

        let fp = changed(&fp, |b| b.grant_permissions(true));
        let names = granted(&fp).expect("a grant");
        assert!(names.contains(&"geolocation".to_owned()), "{names:?}");
        assert!(names.contains(&"notifications".to_owned()), "{names:?}");
    }

    #[test]
    fn a_geolocation_that_is_not_a_position_grants_nothing() {
        for state in [Spoof::Off, Spoof::Natural] {
            let fp = built(Fingerprint::builder().geolocation(state));
            assert_eq!(granted(&fp), None);
        }
    }

    #[test]
    fn granted_permissions_use_names_the_protocol_knows() {
        let fp = changed(&Fingerprint::windows_desktop(), |b| {
            b.grant_permissions(true)
        });

        let map = raw_overrides(&fp);

        let names: Vec<&str> = map["Browser.grantPermissions"]["permissions"]
            .as_array()
            .expect("a list")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(names.contains(&"clipboardReadWrite"), "{names:?}");
        for wrong in ["clipboardRead", "clipboardWrite"] {
            assert!(
                !names.contains(&wrong),
                "{wrong} is not a protocol permission"
            );
        }
    }

    #[test]
    fn native_spoofing_emits_cdp_user_agent_locale() {
        let fp = changed(&Fingerprint::windows_desktop(), |b| b.native_spoofing(true));
        let map = raw_overrides(&fp);
        let ua = map
            .get("Network.setUserAgentOverride")
            .expect("UA override");
        assert!(ua.get("userAgent").is_some());
        assert!(ua.get("acceptLanguage").is_some());
        assert!(ua.get("platform").is_some());
        assert!(ua.get("userAgentMetadata").is_some());
        assert!(map.contains_key("Emulation.setLocaleOverride"));
    }

    #[test]
    fn native_spoofing_skips_js_overrides_for_cdp_dimensions() {
        let fp = changed(&Fingerprint::windows_desktop(), |b| b.native_spoofing(true));
        let script = bootstrap_script(&fp);
        assert!(!script.contains("navigator.userAgent"));
        assert!(!script.contains("navigator.platform"));
        assert!(!script.contains("window.Screen.prototype, 'width'"));
        assert!(!script.contains("Intl.DateTimeFormat"));
        assert!(script.contains("hardwareConcurrency"));
    }

    #[test]
    fn ios_mobile_safari_emits_cdp_mobile_overrides() {
        let fp = changed(&Fingerprint::ios_mobile_safari(), |b| {
            b.native_spoofing(true)
        });
        let map = raw_overrides(&fp);

        let metrics = map
            .get("Emulation.setDeviceMetricsOverride")
            .expect("device metrics override");
        assert_eq!(metrics.get("width").and_then(|v| v.as_u64()), Some(390));
        assert_eq!(metrics.get("height").and_then(|v| v.as_u64()), Some(844));
        assert_eq!(metrics.get("mobile").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            metrics.get("deviceScaleFactor").and_then(|v| v.as_f64()),
            Some(3.0)
        );

        let ua = map
            .get("Network.setUserAgentOverride")
            .expect("UA override");
        // Safari has no User-Agent Client Hints, so none are claimed.
        assert!(ua.get("userAgentMetadata").is_none(), "{ua}");
        assert!(
            ua.get("userAgent")
                .and_then(|v| v.as_str())
                .is_some_and(|agent| agent.contains("iPhone"))
        );
    }

    #[test]
    fn android_mobile_emits_cdp_mobile_overrides() {
        let fp = changed(&Fingerprint::android_mobile(), |b| b.native_spoofing(true));
        let map = raw_overrides(&fp);

        let metrics = map
            .get("Emulation.setDeviceMetricsOverride")
            .expect("device metrics override");
        assert_eq!(metrics.get("width").and_then(|v| v.as_u64()), Some(412));
        assert_eq!(metrics.get("height").and_then(|v| v.as_u64()), Some(915));
        assert_eq!(metrics.get("mobile").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            metrics.get("deviceScaleFactor").and_then(|v| v.as_f64()),
            Some(3.0)
        );

        let ua = map
            .get("Network.setUserAgentOverride")
            .expect("UA override");
        let ua_str = ua.get("userAgent").and_then(|v| v.as_str()).unwrap_or("");
        assert!(ua_str.contains("Linux; Android 10; K"), "{ua_str}");
        assert_eq!(
            ua.get("platform").and_then(|v| v.as_str()),
            Some("Linux armv8l")
        );
        let meta = ua.get("userAgentMetadata").expect("userAgentMetadata");
        assert_eq!(meta.get("mobile").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            meta.get("platform").and_then(|v| v.as_str()),
            Some("Android")
        );
        assert_eq!(
            meta.get("platformVersion").and_then(|v| v.as_str()),
            Some("14.0.0")
        );
    }

    #[test]
    fn a_desktop_screen_is_reported_without_a_viewport_override() {
        let map = raw_overrides(&Fingerprint::windows_desktop());

        assert_eq!(
            map.get("Emulation.setDeviceMetricsOverride"),
            Some(&serde_json::json!({
                "width": 0,
                "height": 0,
                "screenWidth": 1920,
                "screenHeight": 1080,
                "deviceScaleFactor": 1.0,
                "mobile": false,
            })),
            "the browser reports the screen itself and the page keeps its window's viewport"
        );
    }

    #[test]
    fn media_features_are_one_emulated_media_override() {
        let map = raw_overrides(&Fingerprint::macos_desktop());

        let media = map
            .get("Emulation.setEmulatedMedia")
            .expect("the display and preferences are one override");
        let features: Vec<(&str, &str)> = media["features"]
            .as_array()
            .expect("a features array")
            .iter()
            .map(|f| {
                (
                    f["name"].as_str().expect("expected string value"),
                    f["value"].as_str().expect("expected string value"),
                )
            })
            .collect();
        assert_eq!(
            features,
            [
                ("color-gamut", "p3"),
                ("prefers-color-scheme", "light"),
                ("prefers-reduced-motion", "no-preference"),
                ("prefers-reduced-transparency", "no-preference"),
                ("prefers-contrast", "no-preference"),
                ("forced-colors", "none"),
                ("dynamic-range", "standard"),
                ("pointer", "fine"),
                ("hover", "hover"),
            ]
        );
    }

    #[test]
    fn a_fingerprint_without_media_features_sends_no_emulated_media() {
        assert!(!raw_overrides(&Fingerprint::default()).contains_key("Emulation.setEmulatedMedia"));
    }

    #[test]

    fn a_phone_persona_has_no_pdf_viewer() {
        assert!(!pdf_viewer_enabled(&Fingerprint::android_mobile()));
        assert!(!pdf_viewer_enabled(&Fingerprint::ios_mobile_safari()));
        assert!(pdf_viewer_enabled(&Fingerprint::windows_desktop()));
        assert!(
            pdf_viewer_enabled(&Fingerprint::default()),
            "a fingerprint that claims nothing leaves the browser's viewer"
        );
    }

    #[test]

    fn a_phone_persona_turns_touch_emulation_on_with_its_touch_points() {
        let phone = Fingerprint::android_mobile();
        let map = raw_overrides(&phone);

        let touch = map
            .get("Emulation.setTouchEmulationEnabled")
            .expect("a phone persona turns touch emulation on");
        assert_eq!(touch["enabled"], true);
        let points = phone.max_touch_points().value().copied().unwrap_or(5);
        assert_eq!(touch["maxTouchPoints"], points);
    }

    #[test]
    fn a_desktop_persona_leaves_touch_alone() {
        let map = raw_overrides(&Fingerprint::windows_desktop());

        assert!(!map.contains_key("Emulation.setTouchEmulationEnabled"));
    }

    #[test]

    fn a_phone_screen_is_its_viewport() {
        let phone = Fingerprint::android_mobile();
        let map = raw_overrides(&phone);

        let metrics = map
            .get("Emulation.setDeviceMetricsOverride")
            .expect("device metrics override");
        assert_eq!(metrics["width"], 412);
        assert_eq!(metrics["height"], 915);
        assert_eq!(metrics["screenWidth"], 412);
        assert_eq!(metrics["screenHeight"], 915);
        assert_eq!(metrics["mobile"], true);
    }

    #[test]
    fn windows_desktop_native_spoofing_emits_full_cdp_stack() {
        let fp = changed(&Fingerprint::windows_desktop(), |b| b.native_spoofing(true));
        let map = raw_overrides(&fp);

        let metrics = map
            .get("Emulation.setDeviceMetricsOverride")
            .expect("device metrics override");
        assert_eq!(metrics.get("mobile").and_then(|v| v.as_bool()), Some(false));

        let ua = map
            .get("Network.setUserAgentOverride")
            .expect("UA override");
        let meta = ua.get("userAgentMetadata").expect("userAgentMetadata");
        assert_eq!(meta.get("mobile").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            meta.get("platform").and_then(|v| v.as_str()),
            Some("Windows")
        );
        assert_eq!(ua.get("platform").and_then(|v| v.as_str()), Some("Win32"));
        assert_eq!(
            meta.get("platformVersion").and_then(|v| v.as_str()),
            Some("10.0.0")
        );

        assert!(map.contains_key("Emulation.setTimezoneOverride"));
        assert!(map.contains_key("Emulation.setLocaleOverride"));
    }

    /// The `userAgentMetadata` a fingerprint without Client Hints gets.
    fn fallback_metadata(fp: &Fingerprint) -> serde_json::Value {
        assert!(
            fp.client_hints().is_natural(),
            "the fallback is for no hints"
        );
        let ua = user_agent_of(fp);
        build_user_agent_metadata(fp, &ua).expect("metadata")
    }

    fn brands_of(list: &serde_json::Value) -> Vec<(String, String)> {
        list.as_array()
            .expect("a list")
            .iter()
            .map(|b| {
                (
                    b["brand"].as_str().unwrap_or_default().to_owned(),
                    b["version"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    fn pairs(list: &[BrandVersion]) -> Vec<(String, String)> {
        list.iter()
            .map(|b| (b.brand.clone(), b.version.clone()))
            .collect()
    }

    #[test]
    fn the_fallback_sends_the_brands_and_full_versions_of_the_claimed_major() {
        let fp = Fingerprint::macos_desktop();
        let meta = fallback_metadata(&fp);
        let hints = chromium_hints(PRESET_CHROMIUM_MAJOR);
        assert_eq!(brands_of(&meta["brands"]), pairs(&hints.brands));
        assert_eq!(
            brands_of(&meta["fullVersionList"]),
            pairs(&hints.full_version_list)
        );
        assert_eq!(meta["fullVersion"], hints.ua_full_version.as_str());
        assert!(
            !hints.ua_full_version.ends_with(".0.0.0"),
            "a real build, not the frozen {}",
            hints.ua_full_version
        );
        assert_eq!(meta["platform"], "macOS");
        assert_eq!(meta["platformVersion"], "27.0.1");
    }

    #[test]
    fn the_fallback_decoy_brand_follows_the_major_instead_of_being_fixed() {
        // Chrome 155 sends `Not(A:Brand` (measured); another major sends
        // another decoy, so a fixed one gives every other major away.
        let fp = changed(&Fingerprint::windows_desktop(), |b| {
            b.user_agent(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            )
        });
        let measured = brands_of(&fallback_metadata(&fp)["brands"]);
        assert_eq!(
            measured,
            [
                ("Google Chrome".to_owned(), "155".to_owned()),
                ("Chromium".to_owned(), "155".to_owned()),
                ("Not(A:Brand".to_owned(), "24".to_owned()),
            ]
        );
        let fp = changed(&fp, |b| b.core_version(156));
        let newer = brands_of(&fallback_metadata(&fp)["brands"]);
        assert_eq!(newer, pairs(&chromium_hints(156).brands));
        assert!(newer.iter().all(|(brand, _)| brand != "Not(A:Brand"));
        assert_eq!(fallback_metadata(&fp)["fullVersion"], "156.0.8078.35");
    }

    #[test]
    fn the_fallback_names_safari_by_its_version_token() {
        let fp = changed(&Fingerprint::ios_mobile_safari(), |b| {
            b.client_hints(Spoof::Natural)
        });
        let meta = fallback_metadata(&fp);
        assert_eq!(
            brands_of(&meta["brands"]),
            [("Safari".to_owned(), "26".to_owned())]
        );
        assert_eq!(meta["fullVersion"], "26.0");
        assert_eq!(meta["platform"], "iOS");
    }

    #[test]
    fn client_hints_with_a_full_version_list_pass_it_on() {
        let fp = Fingerprint::randomized(OsType::Macos, 3);
        let hints = fp.client_hints().value().cloned().expect("hints");
        let ua = user_agent_of(&fp);
        let meta = build_user_agent_metadata(&fp, &ua).expect("metadata");
        assert_eq!(
            brands_of(&meta["fullVersionList"]),
            pairs(&hints.full_version_list)
        );
        assert_eq!(meta["fullVersion"], hints.ua_full_version.as_str());
    }

    #[test]
    fn versions_are_read_after_their_product_token() {
        let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
                      Chrome/156.0.0.0 Safari/537.36";
        assert_eq!(
            version_after(chrome, "Chrome/").as_deref(),
            Some("156.0.0.0")
        );
        assert_eq!(version_after(chrome, "Version/"), None);
        assert_eq!(
            version_after("x Version/26.0 Mobile/15E148", "Version/").as_deref(),
            Some("26.0")
        );
        assert_eq!(version_after("Chrome/ nothing", "Chrome/"), None);
        assert_eq!(major_of("155.0.8059.40"), Some(155));
    }

    #[test]
    fn the_sandbox_is_turned_off_only_where_it_commonly_cannot_start() {
        let args = launch_args(&Fingerprint::default());
        for switch in ["--no-sandbox", "--disable-setuid-sandbox"] {
            assert_eq!(
                args.contains(&switch.to_owned()),
                cfg!(target_os = "linux"),
                "{switch}"
            );
        }
    }

    #[test]
    fn the_edge_preset_sends_edge_client_hints_and_not_chromes() {
        let fp = Fingerprint::edge_desktop();
        let ua = user_agent_of(&fp);
        let meta = fallback_metadata(&fp);
        let brands = brands_of(&meta["brands"]);
        assert!(
            brands.iter().any(|(b, _)| b == "Microsoft Edge"),
            "{brands:?}"
        );
        assert!(brands.iter().any(|(b, _)| b == "Chromium"), "{brands:?}");
        assert!(
            !brands.iter().any(|(b, _)| b == "Google Chrome"),
            "{brands:?}"
        );
        assert_eq!(
            meta["fullVersion"],
            format!("{PRESET_CHROMIUM_MAJOR}.0.0.0")
        );
        assert!(ua.contains("Edg/"));

        let chrome = fallback_metadata(&Fingerprint::windows_desktop());
        let brands = brands_of(&chrome["brands"]);
        assert!(
            brands.iter().any(|(b, _)| b == "Google Chrome"),
            "{brands:?}"
        );
    }

    #[test]
    fn vivaldi_and_safari_off_client_hints_metadata() {
        let vivaldi = Fingerprint::vivaldi_desktop();
        let ua = user_agent_of(&vivaldi);
        let meta = build_user_agent_metadata(&vivaldi, &ua).expect("vivaldi metadata");
        let brands = brands_of(&meta["brands"]);
        assert!(brands.iter().any(|(b, _)| b == "Vivaldi"), "{brands:?}");
        assert!(brands.iter().any(|(b, _)| b == "Chromium"), "{brands:?}");

        let vivaldi_fallback =
            fallback_metadata(&changed(&vivaldi, |b| b.client_hints(Spoof::Natural)));
        let fallback_brands = brands_of(&vivaldi_fallback["brands"]);
        assert!(
            fallback_brands.iter().any(|(b, _)| b == "Vivaldi"),
            "{fallback_brands:?}"
        );

        let safari_macos = Fingerprint::safari_macos();
        assert!(safari_macos.client_hints().is_off());
        assert_eq!(
            build_user_agent_metadata(&safari_macos, &user_agent_of(&safari_macos)),
            None
        );

        let safari_ios = Fingerprint::ios_mobile_safari();
        assert!(safari_ios.client_hints().is_off());
        assert_eq!(
            build_user_agent_metadata(&safari_ios, &user_agent_of(&safari_ios)),
            None
        );
    }

    #[test]
    fn the_accept_language_header_follows_the_localization_not_the_user_agent() {
        let ua_override = |fp: &Fingerprint| {
            safe_cdp_overrides(fp)
                .into_iter()
                .find(|(method, _)| method == "Network.setUserAgentOverride")
                .map(|(_, params)| params)
                .expect("a user agent override")
        };

        let only_ua = built(Fingerprint::builder().user_agent("Mozilla/5.0 (X11; Linux)"));
        assert!(ua_override(&only_ua).get("acceptLanguage").is_none());

        let placed = built(
            Fingerprint::builder()
                .user_agent("Mozilla/5.0 (X11; Linux)")
                .locale("de-DE"),
        );
        assert_eq!(ua_override(&placed)["acceptLanguage"], "de-DE");

        let natural = built(
            Fingerprint::builder()
                .user_agent("Mozilla/5.0 (X11; Linux)")
                .locale(Spoof::Natural),
        );
        assert!(ua_override(&natural).get("acceptLanguage").is_none());
    }

    #[test]
    fn desktop_native_spoofing_drops_mobile_only_js_patches() {
        let fp = changed(&Fingerprint::linux_desktop(), |b| b.native_spoofing(true));
        let script = bootstrap_script(&fp);
        assert!(!script.contains("maxTouchPoints = 5"));
        assert!(!script.contains("navigator.userAgent"));
        assert!(!script.contains("window.Screen.prototype, 'width'"));
    }

    #[test]
    fn user_agent_metadata_respects_chromium_forks_and_excludes_gecko_safari() {
        let edge = Fingerprint::edge_desktop();
        let edge_meta = build_user_agent_metadata(
            &edge,
            edge.user_agent()
                .as_str()
                .expect("profile payload sets user agent"),
        )
        .expect("user agent metadata builds");
        assert!(edge_meta["brands"].to_string().contains("Microsoft Edge"));

        let brave = Fingerprint::brave_desktop();
        let brave_meta = build_user_agent_metadata(
            &brave,
            brave
                .user_agent()
                .as_str()
                .expect("profile payload sets user agent"),
        )
        .expect("user agent metadata builds");
        assert!(brave_meta["brands"].to_string().contains("Brave"));
        let brave_fallback =
            fallback_metadata(&changed(&brave, |b| b.client_hints(Spoof::Natural)));
        assert!(brave_fallback["brands"].to_string().contains("Brave"));

        let opera = Fingerprint::opera_desktop();
        let opera_meta = build_user_agent_metadata(
            &opera,
            opera
                .user_agent()
                .as_str()
                .expect("profile payload sets user agent"),
        )
        .expect("user agent metadata builds");
        let opera_brands = opera_meta["brands"].to_string();
        assert!(opera_brands.contains("Opera") && opera_brands.contains("136"));
        let opera_fallback =
            fallback_metadata(&changed(&opera, |b| b.client_hints(Spoof::Natural)));
        let opera_fallback_brands = opera_fallback["brands"].to_string();
        assert!(opera_fallback_brands.contains("Opera") && opera_fallback_brands.contains("136"));

        let ff = Fingerprint::firefox_desktop();
        assert!(
            build_user_agent_metadata(
                &ff,
                ff.user_agent()
                    .as_str()
                    .expect("profile payload sets user agent")
            )
            .is_none()
        );
        let safari = Fingerprint::safari_macos();
        assert!(
            build_user_agent_metadata(
                &safari,
                safari
                    .user_agent()
                    .as_str()
                    .expect("profile payload sets user agent")
            )
            .is_none()
        );

        let headless_edge_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                                (KHTML, like Gecko) HeadlessChrome/157.0.0.0 Safari/537.36 HeadlessEdg/157.0.0.0";
        let headless_edge_fp = changed(&Fingerprint::windows_desktop(), |b| {
            b.browser_brand(crate::identity::fingerprint::BrowserBrand::Chrome)
                .user_agent(headless_edge_ua)
                .client_hints(Spoof::Natural)
        });
        let headless_edge_fallback = fallback_metadata(&headless_edge_fp);
        assert!(
            headless_edge_fallback["brands"]
                .to_string()
                .contains("Microsoft Edge"),
            "{headless_edge_fallback}"
        );

        let opera_touch_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) \
                              AppleWebKit/605.1.15 (KHTML, like Gecko) Chrome/155.0.0.0 OPT/139.0.0.0";
        let opera_touch_fp = changed(&Fingerprint::windows_desktop(), |b| {
            b.browser_brand(crate::identity::fingerprint::BrowserBrand::Chrome)
                .user_agent(opera_touch_ua)
                .client_hints(Spoof::Natural)
        });
        let opera_touch_fallback = fallback_metadata(&opera_touch_fp);
        let opera_touch_brands = opera_touch_fallback["brands"].to_string();
        assert!(
            opera_touch_brands.contains("Opera") && opera_touch_brands.contains("139"),
            "{opera_touch_brands}"
        );
    }
}
