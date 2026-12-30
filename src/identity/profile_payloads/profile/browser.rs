use seleniumbase_rs::browser::config::{Browser, BrowserConfig, DriverMode};
#[cfg(feature = "webdriver")]
use seleniumbase_rs::error::SeleniumBaseError;

use super::ProfileParams;
use crate::identity::fingerprint as evasion_fp;
use crate::identity::fingerprint::Fingerprint;

impl ProfileParams {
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
