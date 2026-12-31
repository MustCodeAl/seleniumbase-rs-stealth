use std::sync::{Arc, Mutex};

use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::plugin_api::{
    BrowserFamily, BrowserHandle, Capability, Category, Engine, HostScope, LaunchSettings,
    Metadata, PageHandle, Plugin, PluginSet, Requirements, Result as PluginResult,
    WebRtcPolicy as ApiWebRtcPolicy, async_trait, switch_policy,
};
use seleniumbase_rs::sb_cdp::{LaunchOptions, LaunchOptionsBuilder};
use serde_json::{Value, json};

use super::firefox::{RuntimeOverrideChannel, apply_firefox_tz_env, populate_firefox_prefs};
use super::layer::StealthLayer;
use super::plan::{StealthPlan, family_for_browser};
use super::{BrowserConfigFingerprintExt, LaunchOptionsFingerprintExt};
use crate::identity::fingerprint::{BrowserVersion, Fingerprint, WebRtcPolicy};
use crate::sync::locked;

/// Internal lifecycle hook name used to attach stealth launch/page hooks to
/// `LaunchOptions` and `BrowserConfig`.
pub(super) const STEALTH_HOOK_NAME: &str = "evasion-stealth";

pub(super) fn to_api_webrtc_policy(policy: WebRtcPolicy) -> ApiWebRtcPolicy {
    match policy {
        WebRtcPolicy::DisableNonProxiedUdp => ApiWebRtcPolicy::DisableNonProxiedUdp,
        WebRtcPolicy::PublicAndPrivateInterfaces => {
            ApiWebRtcPolicy::DefaultPublicAndPrivateInterfaces
        }
        WebRtcPolicy::PublicInterfaceOnly => ApiWebRtcPolicy::DefaultPublicInterfaceOnly,
    }
}

/// Internal lifecycle adapter wiring stealth launch arguments and per-page
/// script/CDP/BiDi injection through core's extension host without exposing
/// stealth publicly as a plugin.
#[derive(Debug)]
pub(crate) struct StealthLaunchHook {
    layer: Mutex<Arc<StealthLayer>>,
    target_family: BrowserFamily,
}

impl Clone for StealthLaunchHook {
    fn clone(&self) -> Self {
        let layer = Arc::clone(&locked(&self.layer));
        Self {
            layer: Mutex::new(layer),
            target_family: self.target_family,
        }
    }
}

impl StealthLaunchHook {
    pub(crate) fn for_browser_fingerprint(fingerprint: Fingerprint, browser: Browser) -> Self {
        let plan = StealthPlan::new(&fingerprint);
        Self::for_browser_plan(fingerprint, plan, browser)
    }

    pub(crate) fn for_browser_plan(
        fingerprint: Fingerprint,
        plan: StealthPlan,
        browser: Browser,
    ) -> Self {
        Self::for_browser_layer(StealthLayer::from_plan(fingerprint, plan), browser)
    }

    #[cfg(test)]
    pub(crate) fn from_layer(layer: StealthLayer) -> Self {
        let target_family = layer.target_browser_family();
        Self {
            layer: Mutex::new(Arc::new(layer)),
            target_family,
        }
    }

    pub(crate) fn for_browser_layer(layer: StealthLayer, browser: Browser) -> Self {
        Self {
            layer: Mutex::new(Arc::new(layer)),
            target_family: family_for_browser(browser),
        }
    }

    fn apply_chromium_launch(layer: &StealthLayer, launch: &mut LaunchSettings) {
        if layer.disables_pdf_viewer() {
            launch
                .prefs
                .entry("plugins.always_open_pdf_externally".to_owned())
                .or_insert(Value::Bool(true));
        }
        for arg in layer.launch_args() {
            match switch_policy::switch_name(&arg).as_deref() {
                Some("disable-features") => {
                    merge_permitted_features(&arg, &mut launch.disable_features);
                }
                Some("enable-features") => {
                    merge_permitted_features(&arg, &mut launch.enable_features);
                }
                Some("disable-quic") => {
                    launch.disable_quic = true;
                }
                Some("proxy-server") => {
                    // Routed via typed `launch.proxy` below instead of the refused raw switch.
                }
                _ => {
                    if switch_policy::refusal(&arg).is_none() && !launch.args.contains(&arg) {
                        launch.args.push(arg);
                    }
                }
            }
        }
        if launch.proxy.is_none()
            && let Some(proxy) = layer.effective_proxy()
        {
            launch.proxy = Some(proxy);
        }
        if let Some(policy) = layer.webrtc_policy()
            && launch.webrtc_policy.is_none()
        {
            launch.webrtc_policy = Some(to_api_webrtc_policy(policy));
        }
    }

    async fn try_align_from_browser(
        &self,
        browser: &dyn BrowserHandle,
        method: &str,
        parse: fn(&Value) -> Option<BrowserVersion>,
    ) -> bool {
        match browser.send(method, json!({})).await {
            Ok(value) => {
                if let Some(version) = parse(&value) {
                    let current = Arc::clone(&locked(&self.layer));
                    let aligned = Arc::new(current.align_to_version(&version));
                    *locked(&self.layer) = aligned;
                    return true;
                }
                false
            }
            Err(error) => {
                tracing::debug!(
                    method,
                    %error,
                    "browser version query unavailable during stealth hook setup; keeping preset version"
                );
                false
            }
        }
    }
}

/// Splits a `--disable-features=...` or `--enable-features=...` switch on `,`, drops any
/// policy-refused feature names (`IsolateOrigins`, `site-per-process`), and merges the remaining
/// feature names into `target` without clobbering or duplicating existing entries.
fn merge_permitted_features(arg: &str, target: &mut Vec<String>) {
    let Some((_, raw_list)) = arg.split_once('=') else {
        return;
    };
    for feature in raw_list
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let normalized = feature.trim_start_matches('-');
        if switch_policy::feature_refused(normalized) {
            continue;
        }
        if !target.iter().any(|existing| existing == feature) {
            target.push(feature.to_owned());
        }
    }
}

#[async_trait]
impl Plugin for StealthLaunchHook {
    fn name(&self) -> &str {
        STEALTH_HOOK_NAME
    }

    fn metadata(&self) -> Metadata {
        let has_proxy = locked(&self.layer).effective_proxy().is_some();
        let base = Metadata::new(Category::Privacy)
            .capability(Capability::PageScript(HostScope::Everywhere));
        let mut meta = match self.target_family {
            BrowserFamily::Chromium => base
                .capability(Capability::LaunchArgs)
                .capability(Capability::LaunchPrefs)
                .capability(Capability::LaunchNetwork)
                .capability(Capability::Cdp("Browser".into()))
                .capability(Capability::Cdp("Network".into()))
                .capability(Capability::Cdp("Emulation".into()))
                .capability(Capability::Cdp("Page".into())),
            BrowserFamily::Firefox => base
                .capability(Capability::LaunchArgs)
                .capability(Capability::LaunchPrefs)
                .capability(Capability::Bidi("emulation"))
                .capability(Capability::Bidi("session")),
            _ => base,
        };
        if has_proxy
            && matches!(
                self.target_family,
                BrowserFamily::Chromium | BrowserFamily::Firefox
            )
        {
            meta = meta.capability(Capability::LaunchProxy);
        }
        meta
    }

    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }

    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        Some(Arc::new(self.clone()))
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> PluginResult<()> {
        let layer = Arc::clone(&locked(&self.layer));
        let family = match launch.family() {
            BrowserFamily::Chromium => self.target_family,
            other => other,
        };
        match family {
            BrowserFamily::Chromium => Self::apply_chromium_launch(&layer, launch),
            BrowserFamily::Firefox => {
                populate_firefox_prefs(layer.firefox_prefs_input(), launch);
                if launch.proxy.is_none()
                    && let Some(proxy) = layer.effective_proxy()
                {
                    launch.proxy = Some(proxy);
                }
            }
            _ => {
                tracing::warn!(
                    family = ?family,
                    "Safari/non-Chromium WebDriver does not support stealth launch arguments or \
                     preferences; falling back to Tier B post-navigation script injection only"
                );
            }
        }
        Ok(())
    }

    async fn on_browser(&self, browser: &dyn BrowserHandle) -> PluginResult<()> {
        if locked(&self.layer).is_version_pinned() {
            return Ok(());
        }
        match self.target_family {
            BrowserFamily::Chromium => {
                let _ = self
                    .try_align_from_browser(
                        browser,
                        "Browser.getVersion",
                        BrowserVersion::from_cdp_version,
                    )
                    .await;
            }
            BrowserFamily::Firefox
                if !self
                    .try_align_from_browser(
                        browser,
                        "session.status",
                        BrowserVersion::from_webdriver_version,
                    )
                    .await =>
            {
                let _ = self
                    .try_align_from_browser(
                        browser,
                        "Browser.getVersion",
                        BrowserVersion::from_webdriver_version,
                    )
                    .await;
            }
            _ => {}
        }
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> PluginResult<()> {
        let channel = match self.target_family {
            BrowserFamily::Chromium => RuntimeOverrideChannel::ChromiumCdp,
            BrowserFamily::Firefox if page.engine() == Engine::WebDriver => {
                RuntimeOverrideChannel::FirefoxBidi
            }
            _ => RuntimeOverrideChannel::ScriptOnly,
        };
        let layer = Arc::clone(&locked(&self.layer));
        layer.apply_to_page_handle(page, channel).await
    }
}

fn attach_hook(
    existing: &PluginSet,
    hook: StealthLaunchHook,
) -> Result<PluginSet, SeleniumBaseError> {
    let cloned = existing.clone();
    if cloned.names().contains(&STEALTH_HOOK_NAME) {
        return Ok(cloned);
    }
    Ok(cloned.with_trusted(hook, &[Capability::Cdp("Browser".into())])?)
}

fn build_launch_with_hook(
    options: &LaunchOptions,
    hook: StealthLaunchHook,
    configure: impl FnOnce(LaunchOptionsBuilder) -> LaunchOptionsBuilder,
) -> Result<LaunchOptions, SeleniumBaseError> {
    let builder = configure(options.clone().into_builder());
    let hooks = attach_hook(options.plugins(), hook)?;
    builder.plugins(hooks).build()
}

fn build_config_with_hook(
    base: &BrowserConfig,
    configure: impl FnOnce(&mut BrowserConfig) -> StealthLaunchHook,
) -> Result<BrowserConfig, SeleniumBaseError> {
    let mut config = base.clone();
    let hook = configure(&mut config);
    if config.browser.kind == Browser::Firefox {
        config.session.bidi = true;
        apply_firefox_tz_env(&mut config);
    }
    let hooks = attach_hook(config.plugins.set(), hook)?;
    config.plugins = hooks.into();
    Ok(config)
}

fn apply_layer_to_browser_config(config: &mut BrowserConfig, layer: &StealthLayer) {
    if config.browser.user_agent.is_none() {
        config.browser.user_agent = layer.effective_user_agent();
    }
    if config.browser.lang.is_none() {
        config.browser.lang = layer.effective_primary_lang();
    }
    if config.browser.timezone.is_none() {
        config.browser.timezone = layer.effective_timezone();
    }
    if config.browser.geolocation.is_none()
        && let Some(geo) = layer.effective_geolocation()
    {
        config.browser.geolocation = Some((geo.latitude, geo.longitude, geo.accuracy));
    }
    if config.browser.platform.is_none() {
        config.browser.platform = layer.effective_platform();
    }
    if config.browser.proxy.server.is_none()
        && let Some(proxy) = layer.effective_proxy()
    {
        config.browser.proxy.server = Some(proxy);
    }
}

impl crate::identity::profile_payloads::ProfileParams {
    /// Translates the external profile payload into a [`BrowserConfig`] that
    /// `seleniumbase-rs` can launch.
    ///
    /// Not every anti-detect flag has a direct Selenium/Chrome capability
    /// equivalent. The conversion applies the values that do map cleanly:
    /// browser type, user agent, locale, proxy, and extra command-line flags.
    pub fn to_browser_config(&self, container_url: impl Into<String>) -> BrowserConfig {
        let (mut config, fingerprint) = self.build_browser_config_parts(container_url);
        let browser = config.browser.kind;
        match attach_hook(
            config.plugins.set(),
            StealthLaunchHook::for_browser_fingerprint(fingerprint, browser),
        ) {
            Ok(hooks) => config.plugins = hooks.into(),
            Err(error) => {
                tracing::warn!(%error, "could not attach stealth launch hook to browser config");
            }
        }
        config
    }
}

impl LaunchOptionsFingerprintExt for LaunchOptions {
    fn with_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<LaunchOptions, SeleniumBaseError> {
        let resolved = fingerprint.resolved_mimics_cow().into_owned();
        let plan = StealthPlan::new(&resolved);
        let layer = StealthLayer::from_plan(resolved, plan);
        let hook = StealthLaunchHook::for_browser_layer(layer.clone(), Browser::Chrome);
        build_launch_with_hook(self, hook, |builder| {
            layer.apply_to_launch_builder(self, builder)
        })
    }

    fn with_stealth(
        &self,
        layer: impl Into<StealthLayer>,
    ) -> Result<LaunchOptions, SeleniumBaseError> {
        let layer = layer.into();
        let hook = StealthLaunchHook::for_browser_layer(layer.clone(), Browser::Chrome);
        build_launch_with_hook(self, hook, |builder| {
            layer.apply_to_launch_builder(self, builder)
        })
    }
}

impl BrowserConfigFingerprintExt for BrowserConfig {
    fn with_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<BrowserConfig, SeleniumBaseError> {
        let resolved = fingerprint.resolved_mimics_cow().into_owned();
        let plan = StealthPlan::new(&resolved);
        let layer = StealthLayer::from_plan(resolved, plan);
        build_config_with_hook(self, move |config| {
            apply_layer_to_browser_config(config, &layer);
            StealthLaunchHook::for_browser_layer(layer, config.browser.kind)
        })
    }

    fn with_stealth(
        &self,
        layer: impl Into<StealthLayer>,
    ) -> Result<BrowserConfig, SeleniumBaseError> {
        let layer = layer.into();
        build_config_with_hook(self, move |config| {
            apply_layer_to_browser_config(config, &layer);
            StealthLaunchHook::for_browser_layer(layer, config.browser.kind)
        })
    }
}
