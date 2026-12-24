use std::sync::{Arc, Mutex};

use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::plugin_api::{
    BrowserFamily, BrowserHandle, Capability, Category, Engine, HostScope, LaunchSettings,
    Metadata, PageHandle, Plugin, PluginSet, Requirements, Result as PluginResult,
    WebRtcPolicy as ApiWebRtcPolicy, async_trait, switch_policy,
};
use seleniumbase_rs::sb_cdp::{LaunchOptions, LaunchOptionsBuilder, WorkerOverrides};
use serde_json::{Value, json};

use super::firefox::{
    FirefoxBidiInput, FirefoxPrefsInput, RuntimeOverrideChannel, apply_firefox_tz_env,
    firefox_geolocation_state, populate_firefox_prefs,
};
use super::layer::StealthLayer;
use super::plan::{
    StealthPlan, client_hints_strip_rule, family_for_browser, send_plan_overrides,
    worker_overrides_for_fingerprint,
};
use super::{BrowserConfigFingerprintExt, LaunchOptionsFingerprintExt};
use crate::client::evasions::{launch_args, pdf_viewer_enabled};
use crate::identity::fingerprint::{BrowserVersion, Fingerprint, WebRtcPolicy};
use crate::sync::locked;

/// Internal lifecycle hook name used to attach stealth launch/page hooks to
/// `LaunchOptions` and `BrowserConfig`.
pub(super) const STEALTH_HOOK_NAME: &str = "evasion-stealth";

/// Internal lifecycle adapter wiring stealth launch arguments and per-page
/// script/CDP injection through core's extension host without exposing stealth
/// publicly as a plugin.
#[derive(Clone, Debug)]
pub(super) enum HookPayload {
    Fingerprint {
        fingerprint: Box<Fingerprint>,
        plan: StealthPlan,
    },
    Layer(Box<StealthLayer>),
}

impl HookPayload {
    fn is_version_pinned(&self) -> bool {
        match self {
            Self::Fingerprint { fingerprint, .. } => fingerprint.is_version_pinned(),
            Self::Layer(layer) => layer.is_version_pinned(),
        }
    }

    fn aligned_to_version(&self, version: &BrowserVersion) -> Self {
        match self {
            Self::Fingerprint { fingerprint, .. } => {
                let aligned = fingerprint.align_to_version(version);
                let plan = StealthPlan::new(&aligned);
                Self::Fingerprint {
                    fingerprint: Box::new(aligned),
                    plan,
                }
            }
            Self::Layer(layer) => Self::Layer(Box::new(layer.align_to_version(version))),
        }
    }
}

pub(super) fn to_api_webrtc_policy(policy: WebRtcPolicy) -> ApiWebRtcPolicy {
    match policy {
        WebRtcPolicy::DisableNonProxiedUdp => ApiWebRtcPolicy::DisableNonProxiedUdp,
        WebRtcPolicy::PublicAndPrivateInterfaces => {
            ApiWebRtcPolicy::DefaultPublicAndPrivateInterfaces
        }
        WebRtcPolicy::PublicInterfaceOnly => ApiWebRtcPolicy::DefaultPublicInterfaceOnly,
    }
}

fn payload_disables_pdf_viewer(payload: &HookPayload) -> bool {
    match payload {
        HookPayload::Fingerprint { fingerprint, .. } => !pdf_viewer_enabled(fingerprint),
        HookPayload::Layer(layer) => layer.disables_pdf_viewer(),
    }
}

fn firefox_prefs_input(payload: &HookPayload) -> FirefoxPrefsInput {
    match payload {
        HookPayload::Fingerprint { fingerprint, .. } => {
            FirefoxPrefsInput::from_fingerprint(fingerprint)
        }
        HookPayload::Layer(layer) => FirefoxPrefsInput {
            disables_pdf_viewer: layer.disables_pdf_viewer(),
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

#[derive(Debug)]
pub(crate) struct StealthLaunchHook {
    payload: Mutex<Arc<HookPayload>>,
    target_family: BrowserFamily,
}

impl Clone for StealthLaunchHook {
    fn clone(&self) -> Self {
        let payload = Arc::clone(&locked(&self.payload));
        Self {
            payload: Mutex::new(payload),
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
        Self {
            payload: Mutex::new(Arc::new(HookPayload::Fingerprint {
                fingerprint: Box::new(fingerprint),
                plan,
            })),
            target_family: family_for_browser(browser),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_layer(layer: StealthLayer) -> Self {
        let target_family = layer.target_browser_family();
        Self {
            payload: Mutex::new(Arc::new(HookPayload::Layer(Box::new(layer)))),
            target_family,
        }
    }

    pub(crate) fn for_browser_layer(layer: StealthLayer, browser: Browser) -> Self {
        Self {
            payload: Mutex::new(Arc::new(HookPayload::Layer(Box::new(layer)))),
            target_family: family_for_browser(browser),
        }
    }

    fn apply_chromium_launch(payload: &HookPayload, launch: &mut LaunchSettings) {
        if payload_disables_pdf_viewer(payload) {
            launch
                .prefs
                .entry("plugins.always_open_pdf_externally".to_owned())
                .or_insert(Value::Bool(true));
        }
        match payload {
            HookPayload::Fingerprint { fingerprint, .. } => {
                for arg in launch_args(fingerprint) {
                    if switch_policy::refusal(&arg).is_none() && !launch.args.contains(&arg) {
                        launch.args.push(arg);
                    }
                }
                if let Some(policy) = fingerprint.policy().webrtc_policy
                    && launch.webrtc_policy.is_none()
                {
                    launch.webrtc_policy = Some(to_api_webrtc_policy(policy));
                }
            }
            HookPayload::Layer(layer) => {
                for arg in layer.launch_args() {
                    if switch_policy::refusal(&arg).is_none() && !launch.args.contains(&arg) {
                        launch.args.push(arg);
                    }
                }
                if let Some(policy) = layer.webrtc_policy()
                    && launch.webrtc_policy.is_none()
                {
                    launch.webrtc_policy = Some(to_api_webrtc_policy(policy));
                }
            }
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
                    let current = Arc::clone(&locked(&self.payload));
                    let aligned = Arc::new(current.aligned_to_version(&version));
                    *locked(&self.payload) = aligned;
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

#[async_trait]
impl Plugin for StealthLaunchHook {
    fn name(&self) -> &str {
        STEALTH_HOOK_NAME
    }

    fn metadata(&self) -> Metadata {
        let base = Metadata::new(Category::Privacy)
            .capability(Capability::PageScript(HostScope::Everywhere));
        match self.target_family {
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
                .capability(Capability::LaunchPrefs),
            _ => base,
        }
    }

    fn requirements(&self) -> Requirements {
        Requirements::empty()
    }

    fn per_launch(&self) -> Option<Arc<dyn Plugin>> {
        Some(Arc::new(self.clone()))
    }

    async fn before_launch(&self, launch: &mut LaunchSettings) -> PluginResult<()> {
        let payload = Arc::clone(&locked(&self.payload));
        match self.target_family {
            BrowserFamily::Chromium => Self::apply_chromium_launch(&payload, launch),
            BrowserFamily::Firefox => {
                populate_firefox_prefs(firefox_prefs_input(&payload), &mut launch.prefs);
            }
            _ => {
                tracing::warn!(
                    family = ?self.target_family,
                    "Safari/non-Chromium WebDriver does not support stealth launch arguments or \
                     preferences; falling back to Tier B post-navigation script injection only"
                );
            }
        }
        Ok(())
    }

    async fn on_browser(&self, browser: &dyn BrowserHandle) -> PluginResult<()> {
        if locked(&self.payload).is_version_pinned() {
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
        let payload = Arc::clone(&locked(&self.payload));
        match payload.as_ref() {
            HookPayload::Fingerprint { fingerprint, plan } => {
                let init = plan.init_script();
                if !init.is_empty() {
                    page.add_init_script(init).await?;
                }
                match channel {
                    RuntimeOverrideChannel::ChromiumCdp => {
                        send_plan_overrides(page, plan, "applying fingerprint override failed")
                            .await?;
                    }
                    RuntimeOverrideChannel::FirefoxBidi => {
                        let input = FirefoxBidiInput::from_fingerprint(fingerprint);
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
                    RuntimeOverrideChannel::ScriptOnly => {}
                }
            }
            HookPayload::Layer(layer) => {
                layer.apply_to_page_handle(page, channel).await?;
            }
        }
        Ok(())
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
        let resolved = fingerprint.resolved_mimics_cow();
        let fp = resolved.as_ref();
        let plan = StealthPlan::new(fp);
        let worker_script = plan.worker_script().to_owned();
        let user_agent = fp.user_agent().as_str().map(str::to_owned);
        let lang = fp.locale().as_str().map(str::to_owned);
        let timezone = fp.timezone().as_str().map(str::to_owned);
        let geolocation = fp.geolocation().value().copied();
        let platform = fp.platform().as_str().map(str::to_owned);
        let webrtc_policy = fp.policy().webrtc_policy;
        let worker_overrides: Option<WorkerOverrides> = self
            .worker_overrides()
            .is_none()
            .then(|| worker_overrides_for_fingerprint(fp));
        let strip_client_hints = fp.client_hints().is_off();
        let hook =
            StealthLaunchHook::for_browser_plan(resolved.into_owned(), plan, Browser::Chrome);

        build_launch_with_hook(self, hook, |mut builder| {
            if self.user_agent().is_none()
                && let Some(ua) = user_agent
            {
                builder = builder.user_agent(ua);
            }
            if self.lang().is_none()
                && let Some(lang) = lang
            {
                builder = builder.lang(lang);
            }
            if self.timezone().is_none()
                && let Some(tz) = timezone
            {
                builder = builder.timezone(tz);
            }
            if self.geolocation().is_none()
                && let Some(geo) = geolocation
            {
                builder = builder.geolocation(geo.latitude, geo.longitude, geo.accuracy);
            }
            if self.platform().is_none()
                && let Some(platform) = platform
            {
                builder = builder.platform(platform);
            }
            if let Some(policy) = webrtc_policy {
                builder = builder.webrtc_policy(policy.into());
            }
            if let Some(overrides) = worker_overrides {
                builder = builder.worker_overrides(overrides);
            }
            if !worker_script.is_empty() {
                builder = builder.worker_init_script(worker_script);
            }
            if strip_client_hints {
                builder = builder.fallback_intercept_rule(client_hints_strip_rule());
            }
            builder
        })
    }

    fn with_stealth(&self, layer: &StealthLayer) -> Result<LaunchOptions, SeleniumBaseError> {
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
        let resolved = fingerprint.resolved_mimics_cow();
        let fp = resolved.as_ref();
        let user_agent = fp.user_agent().as_str().map(str::to_owned);
        let lang = fp.locale().as_str().map(str::to_owned);
        let timezone = fp.timezone().as_str().map(str::to_owned);
        let geolocation = fp.geolocation().value().copied();
        let platform = fp.platform().as_str().map(str::to_owned);
        let owned_fp = resolved.into_owned();

        build_config_with_hook(self, move |config| {
            if config.browser.user_agent.is_none() {
                config.browser.user_agent = user_agent;
            }
            if config.browser.lang.is_none() {
                config.browser.lang = lang;
            }
            if config.browser.timezone.is_none() {
                config.browser.timezone = timezone;
            }
            if config.browser.geolocation.is_none()
                && let Some(geo) = geolocation
            {
                config.browser.geolocation = Some((geo.latitude, geo.longitude, geo.accuracy));
            }
            if config.browser.platform.is_none() {
                config.browser.platform = platform;
            }
            StealthLaunchHook::for_browser_fingerprint(owned_fp, config.browser.kind)
        })
    }

    fn with_stealth(&self, layer: &StealthLayer) -> Result<BrowserConfig, SeleniumBaseError> {
        let layer_for_hook = layer.clone();
        build_config_with_hook(self, move |config| {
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
            StealthLaunchHook::for_browser_layer(layer_for_hook, config.browser.kind)
        })
    }
}
