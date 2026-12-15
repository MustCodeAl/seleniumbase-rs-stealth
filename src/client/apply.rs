//! Giving a tab or launched browser an identity from a [`Fingerprint`],
//! [`ProfileFingerprint`], [`GeneratedFingerprint`], or [`StealthLayer`].
//!
//! Stealth is exposed as a first-class module rather than a user-facing plugin:
//!
//! - [`StealthPlan`] packages the document bootstrap script and safe CDP
//!   protocol overrides for a [`Fingerprint`] apart from any live connection.
//! - [`StealthLayer`] packages a full stealth identity (core [`Fingerprint`],
//!   [`ProfileFingerprint`], and selective [`StealthScriptBundle`]) for launch
//!   or direct page injection.
//! - [`LaunchOptionsFingerprintExt`] and [`BrowserConfigFingerprintExt`] layer
//!   a [`Fingerprint`] or [`StealthLayer`] onto pure CDP [`LaunchOptions`] and
//!   WebDriver [`BrowserConfig`] respectively.
//! - [`PageFingerprintExt`] and `BaseCaseFingerprintExt` (feature `webdriver`)
//!   provide per-page application, capture, and comparison helpers over
//!   `seleniumbase_rs::sb_cdp::Page` and `seleniumbase_rs::BaseCase`.

use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;

#[cfg(feature = "webdriver")]
use seleniumbase_rs::BaseCase;
use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::browser::config::Browser;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::plugin_api::{
    BrowserFamily, BrowserHandle, Capability, Category, HostScope, LaunchSettings, Metadata,
    PageHandle, Plugin, PluginSet, Requirements, Result as PluginResult,
    WebRtcPolicy as ApiWebRtcPolicy, async_trait, switch_policy,
};
use seleniumbase_rs::sb_cdp::{LaunchOptions, Page, WorkerOverrides};
use serde_json::{Map, Value, json};

use crate::client::evasions::{
    launch_args, pdf_viewer_enabled, safe_cdp_overrides, session_script,
};
use crate::client::script::{StealthScriptBundle, StealthScriptOptions};
#[cfg(feature = "webdriver")]
use crate::identity::capture::capture_async_script;
use crate::identity::capture::{CapturedFingerprint, capture_expression, timestamp};
use crate::identity::fingerprint::{
    BrowserVersion, Fingerprint, FingerprintComparison, FingerprintGenerator, GeneratedFingerprint,
    OsType, ProfileFingerprint, WebRtcPolicy,
};
use crate::sync::locked;

/// The override that grants permissions. It is browser-wide, so it needs the
/// context of the tab it is for and is sent separately.
const PERMISSIONS: &str = "Browser.grantPermissions";

/// The command that installs a script to run in every new document before
/// the page's own scripts.
const INIT_SCRIPT_COMMAND: &str = "Page.addScriptToEvaluateOnNewDocument";

/// Internal lifecycle hook name used to attach stealth launch/page hooks to
/// `LaunchOptions` and `BrowserConfig`.
const STEALTH_HOOK_NAME: &str = "evasion-stealth";

/// Number of leading commands in [`StealthPlan`] that must complete sequentially before
/// pipelining overrides: `Page.addScriptToEvaluateOnNewDocument` and `Network.enable`.
const SEQUENTIAL_PLAN_PREFIX_LEN: usize = 2;

/// What it takes to give a page the identity of a [`Fingerprint`], worked out
/// once, whatever carries the commands to the browser.
#[derive(Clone)]
pub struct StealthPlan {
    /// Commands for the page's own session, in the order they are sent: the
    /// init script first, as `Page.addScriptToEvaluateOnNewDocument`.
    tab: Vec<(String, Value)>,
    /// `WorkerGlobalScope`-safe bootstrap script for dedicated/shared workers.
    worker_script: String,
    /// Permissions to grant in the page's browser context, if any.
    permissions: Option<Vec<String>>,
}

impl fmt::Debug for StealthPlan {
    /// Counts instead of printing: the bootstrap script is thousands of lines.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StealthPlan")
            .field("tab_commands", &self.tab.len())
            .field("permissions", &self.permissions.as_ref().map(Vec::len))
            .finish()
    }
}

impl StealthPlan {
    /// Works out the plan for `fingerprint`: the same script and commands
    /// whether a WebSocket or an in-process channel carries them.
    ///
    /// Enables `Network` before overrides because commands such as blocked URLs
    /// only take effect once the network domain is active, and omits
    /// `Proxy-Authorization` headers so credentials are answered through the
    /// proxy challenge instead of reaching visited origins.
    #[must_use]
    pub fn new(fingerprint: &Fingerprint) -> Self {
        let mut tab = vec![
            (
                INIT_SCRIPT_COMMAND.to_owned(),
                json!({ "source": session_script(fingerprint) }),
            ),
            ("Network.enable".to_owned(), json!({})),
        ];
        let mut permissions = None;
        for (method, params) in safe_cdp_overrides(fingerprint) {
            if method == PERMISSIONS {
                permissions = params["permissions"].as_array().map(|names| {
                    names
                        .iter()
                        .filter_map(|name| name.as_str().map(str::to_owned))
                        .collect()
                });
            } else {
                tab.push((method, params));
            }
        }
        let worker_script = StealthScriptBundle::worker_script_for_fingerprint(fingerprint);
        Self {
            tab,
            worker_script,
            permissions,
        }
    }

    /// The script that makes the page's own scripts read the fingerprint.
    #[must_use]
    pub fn init_script(&self) -> &str {
        self.tab
            .first()
            .and_then(|(_, params)| params["source"].as_str())
            .unwrap_or_default()
    }

    /// The `WorkerGlobalScope`-safe script for dedicated and shared workers.
    #[must_use]
    pub fn worker_script(&self) -> &str {
        &self.worker_script
    }

    /// Every command for the page's own protocol session, in order.
    pub fn commands(&self) -> impl ExactSizeIterator<Item = (&str, &Value)> + '_ {
        self.tab
            .iter()
            .map(|(method, params)| (method.as_str(), params))
    }

    /// The commands after the init script, in order: `Network.enable`, then
    /// the overrides sorted by command name.
    pub fn overrides(&self) -> impl ExactSizeIterator<Item = (&str, &Value)> + '_ {
        self.commands().skip(1)
    }

    /// The commands for the tab's own protocol session, in order.
    #[cfg(test)]
    pub(crate) fn tab_commands(&self) -> &[(String, Value)] {
        &self.tab
    }

    /// The parameters of `Browser.grantPermissions` for a page in the browser
    /// context `context` (`None` for the default one), if the fingerprint
    /// grants any.
    #[must_use]
    pub fn permission_grant(&self, context: Option<&str>) -> Option<Value> {
        let names = self
            .permissions
            .as_ref()
            .filter(|names| !names.is_empty())?;
        let mut params = json!({ "permissions": names });
        if let Some(context) = context {
            params["browserContextId"] = json!(context);
        }
        Some(params)
    }
}

/// Complete stealth layer combining launch configuration, CDP protocol
/// overrides, and a selective [`StealthScriptBundle`].
///
/// Apply a `StealthLayer` to a launch configuration with
/// [`LaunchOptionsFingerprintExt::with_stealth`] or
/// [`BrowserConfigFingerprintExt::with_stealth`], or directly to an open page
/// via [`PageFingerprintExt::apply_stealth_layer`],
/// `BaseCaseFingerprintExt::apply_stealth_layer` (feature `webdriver`), or
/// [`StealthLayer::inject_script`].
#[derive(Clone, Debug)]
pub struct StealthLayer {
    bundle: StealthScriptBundle,
    plan: Option<StealthPlan>,
    fingerprint: Option<Fingerprint>,
    profile: Option<ProfileFingerprint>,
    script_options: Option<StealthScriptOptions>,
}

impl StealthLayer {
    /// Creates a stealth layer from a core [`Fingerprint`].
    #[must_use]
    pub fn new(fingerprint: Fingerprint) -> Self {
        let bundle = StealthScriptBundle::new(&fingerprint);
        let plan = StealthPlan::new(&fingerprint);
        let profile = ProfileFingerprint::from_fingerprint(&fingerprint);
        Self {
            bundle,
            plan: Some(plan),
            fingerprint: Some(fingerprint),
            profile: Some(profile),
            script_options: None,
        }
    }

    /// Creates a stealth layer from a [`ProfileFingerprint`].
    #[must_use]
    pub fn from_profile(profile: ProfileFingerprint) -> Self {
        let bundle = StealthScriptBundle::from_profile(&profile);
        Self {
            bundle,
            plan: None,
            fingerprint: None,
            profile: Some(profile),
            script_options: None,
        }
    }

    /// Creates a stealth layer from a [`GeneratedFingerprint`].
    #[must_use]
    pub fn from_generated(generated: GeneratedFingerprint) -> Self {
        let bundle = StealthScriptBundle::from_generated(&generated);
        let plan = StealthPlan::new(&generated.fingerprint);
        Self {
            bundle,
            plan: Some(plan),
            fingerprint: Some(generated.fingerprint),
            profile: Some(generated.profile),
            script_options: None,
        }
    }

    /// Creates a randomized Windows stealth layer seeded by `seed`.
    #[must_use]
    pub fn randomized(seed: u64) -> Self {
        Self::randomized_for(OsType::Windows, seed)
    }

    /// Creates a randomized stealth layer for `os` seeded by `seed`.
    #[must_use]
    pub fn randomized_for(os: OsType, seed: u64) -> Self {
        let generated = FingerprintGenerator::new(seed).os(os).generate();
        Self::from_generated(generated)
    }

    fn new_with_options(fingerprint: Fingerprint, options: StealthScriptOptions) -> Self {
        let profile = ProfileFingerprint::from_fingerprint(&fingerprint);
        let bundle = StealthScriptBundle::from_profile_with(&profile, &options);
        let plan = StealthPlan::new(&fingerprint);
        Self {
            bundle,
            plan: Some(plan),
            fingerprint: Some(fingerprint),
            profile: Some(profile),
            script_options: Some(options),
        }
    }

    fn from_generated_with_options(
        generated: GeneratedFingerprint,
        options: StealthScriptOptions,
    ) -> Self {
        let bundle = StealthScriptBundle::from_generated_with(&generated, &options);
        let plan = StealthPlan::new(&generated.fingerprint);
        Self {
            bundle,
            plan: Some(plan),
            fingerprint: Some(generated.fingerprint),
            profile: Some(generated.profile),
            script_options: Some(options),
        }
    }

    /// Creates a balanced stealth layer for `os` seeded by `seed` (all core,
    /// worker, console, mouse, WebRTC, Intl, and media guards enabled while
    /// keeping pixel/audio/SVG output visually lossless).
    #[must_use]
    pub fn balanced(os: OsType, seed: u64) -> Self {
        let generated = FingerprintGenerator::new(seed).os(os).generate();
        Self::from_generated_with_options(generated, StealthScriptOptions::balanced())
    }

    /// Creates a strict stealth layer for `os` seeded by `seed` with all 42
    /// script evasion surfaces enabled.
    #[must_use]
    pub fn strict(os: OsType, seed: u64) -> Self {
        let generated = FingerprintGenerator::new(seed).os(os).generate();
        Self::from_generated_with_options(generated, StealthScriptOptions::strict())
    }

    /// Creates a minimal stealth layer for `os` seeded by `seed` covering core
    /// webdriver, runtime, and permissions masking.
    #[must_use]
    pub fn minimal(os: OsType, seed: u64) -> Self {
        let generated = FingerprintGenerator::new(seed).os(os).generate();
        Self::from_generated_with_options(generated, StealthScriptOptions::minimal())
    }

    /// Rebuilds this layer's [`StealthScriptBundle`] using selective
    /// [`StealthScriptOptions`].
    #[must_use]
    pub fn with_script_options(mut self, options: &StealthScriptOptions) -> Self {
        self.script_options = Some(options.clone());
        if let Some(profile) = &self.profile {
            self.bundle = StealthScriptBundle::from_profile_with(profile, options);
        } else if let Some(fp) = &self.fingerprint {
            let profile = ProfileFingerprint::from_fingerprint(fp);
            self.bundle = StealthScriptBundle::from_profile_with(&profile, options);
            self.profile = Some(profile);
        }
        self
    }

    /// Returns `true` when this layer's underlying fingerprint has an explicitly
    /// pinned browser version rather than an unpinned preset or draw.
    #[must_use]
    pub fn is_version_pinned(&self) -> bool {
        self.fingerprint
            .as_ref()
            .is_some_and(Fingerprint::is_version_pinned)
    }

    /// Returns a copy of this layer aligned to a live browser version string
    /// (such as `"Chrome/160.0.8190.12"`, `"Edg/162.0.3400.1"`, or `"Firefox/150.0"`),
    /// rebuilding the [`StealthPlan`] and [`StealthScriptBundle`] while
    /// preserving any configured [`StealthScriptOptions`].
    #[must_use]
    pub fn align_to_browser_version(&self, version: &str) -> Self {
        let Some(parsed) = BrowserVersion::parse(version) else {
            return self.clone();
        };
        self.align_to_version(&parsed)
    }

    /// Returns a copy of this layer aligned to a parsed [`BrowserVersion`].
    #[must_use]
    pub fn align_to_version(&self, version: &BrowserVersion) -> Self {
        let fingerprint = self
            .fingerprint
            .as_ref()
            .map(|fp| fp.align_to_version(version));
        let profile = self
            .profile
            .as_ref()
            .map(|profile| profile.align_to_version(version))
            .or_else(|| {
                fingerprint
                    .as_ref()
                    .map(ProfileFingerprint::from_fingerprint)
            });
        let plan = fingerprint.as_ref().map(StealthPlan::new);
        let bundle = match (&profile, &self.script_options) {
            (Some(profile), Some(options)) => {
                StealthScriptBundle::from_profile_with(profile, options)
            }
            (Some(profile), None) => StealthScriptBundle::from_profile(profile),
            (None, _) => self.bundle.clone(),
        };
        Self {
            bundle,
            plan,
            fingerprint,
            profile,
            script_options: self.script_options.clone(),
        }
    }

    /// Returns a copy of this layer aligned to browser `major`.
    #[must_use]
    pub fn align_to_major(&self, major: u32) -> Self {
        if major == 0 {
            return self.clone();
        }
        self.align_to_version(&BrowserVersion::new(major))
    }

    /// Returns the compiled stealth script bundle.
    #[must_use]
    pub const fn bundle(&self) -> &StealthScriptBundle {
        &self.bundle
    }

    /// Returns the precomputed [`StealthPlan`] for the core fingerprint, if present.
    #[must_use]
    pub const fn plan(&self) -> Option<&StealthPlan> {
        self.plan.as_ref()
    }

    /// Returns the active [`ProfileFingerprint`], if available.
    #[must_use]
    pub const fn profile(&self) -> Option<&ProfileFingerprint> {
        self.profile.as_ref()
    }

    /// Returns the core [`Fingerprint`], if available.
    #[must_use]
    pub const fn fingerprint(&self) -> Option<&Fingerprint> {
        self.fingerprint.as_ref()
    }

    /// Returns the selective [`StealthScriptOptions`] configured on this layer, if any.
    #[must_use]
    pub const fn script_options(&self) -> Option<&StealthScriptOptions> {
        self.script_options.as_ref()
    }

    /// Returns the WebRTC IP handling policy configured by this layer, if any.
    #[must_use]
    pub fn webrtc_policy(&self) -> Option<WebRtcPolicy> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.webrtc_policy)
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.policy().webrtc_policy)
            })
    }

    /// Computes deduplicated Chromium launch arguments for this stealth layer.
    #[must_use]
    pub fn launch_args(&self) -> Vec<String> {
        fn push_unique(args: &mut Vec<String>, arg: String) {
            if !args.contains(&arg) {
                args.push(arg);
            }
        }

        let mut args = vec!["--disable-blink-features=AutomationControlled".to_owned()];

        if let Some(fp) = &self.fingerprint {
            for arg in launch_args(fp) {
                push_unique(&mut args, arg);
            }
        }

        if let Some(profile) = &self.profile {
            if let Some(ua) = &profile.user_agent
                && !args.iter().any(|a| a.starts_with("--user-agent="))
            {
                push_unique(&mut args, format!("--user-agent={ua}"));
            }
            if let Some(first_lang) = profile
                .languages
                .first()
                .and_then(|l| l.split(';').next())
                .map(str::trim)
                .filter(|l| !l.is_empty())
                && !args.iter().any(|a| a.starts_with("--lang="))
            {
                push_unique(&mut args, format!("--lang={first_lang}"));
            }
            if let (Some(width), Some(height)) = (profile.screen_width, profile.screen_height)
                && !args.iter().any(|a| a.starts_with("--window-size="))
            {
                push_unique(&mut args, format!("--window-size={width},{height}"));
            }
        } else if let Some(fp) = &self.fingerprint {
            if let Some(ua) = fp.user_agent().value()
                && !args.iter().any(|a| a.starts_with("--user-agent="))
            {
                push_unique(&mut args, format!("--user-agent={ua}"));
            }
            if let Some(lang) = fp.locale().value().map(String::as_str).or_else(|| {
                fp.languages()
                    .value()
                    .and_then(|s| s.split(',').next())
                    .and_then(|s| s.split(';').next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            }) && !args.iter().any(|a| a.starts_with("--lang="))
            {
                push_unique(&mut args, format!("--lang={lang}"));
            }
            if let Some(screen) = fp.screen().value()
                && !args.iter().any(|a| a.starts_with("--window-size="))
            {
                push_unique(
                    &mut args,
                    format!("--window-size={},{}", screen.width, screen.height),
                );
            }
        }

        args
    }

    /// Injects this layer's compiled script bundle into any page-like handle
    /// implementing [`PageScriptTarget`].
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if script registration fails.
    pub async fn inject_script<P: ?Sized + PageScriptTarget>(
        &self,
        page: &P,
    ) -> Result<(), SeleniumBaseError> {
        page.add_init_script(self.bundle.script()).await
    }

    pub(crate) fn effective_user_agent(&self) -> Option<String> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.user_agent.clone())
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.user_agent().as_str().map(str::to_owned))
            })
    }

    pub(crate) fn effective_accept_languages(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| {
                fp.languages()
                    .as_str()
                    .filter(|langs| !langs.is_empty())
                    .or_else(|| fp.locale().as_str())
                    .map(str::to_owned)
            })
            .or_else(|| {
                self.profile
                    .as_ref()
                    .filter(|profile| !profile.languages.is_empty())
                    .map(|profile| profile.languages.join(","))
            })
    }

    pub(crate) fn effective_primary_lang(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.locale().value().cloned())
            .or_else(|| {
                self.profile.as_ref().and_then(|profile| {
                    profile
                        .languages
                        .first()
                        .and_then(|lang| lang.split(';').next())
                        .map(str::trim)
                        .filter(|lang| !lang.is_empty())
                        .map(str::to_owned)
                })
            })
    }

    #[cfg(test)]
    pub(crate) fn target_browser_family(&self) -> BrowserFamily {
        self.fingerprint
            .as_ref()
            .map_or(BrowserFamily::Chromium, family_for_fingerprint)
    }

    async fn apply_to_page_handle(
        &self,
        page: &dyn PageHandle,
        send_cdp: bool,
    ) -> PluginResult<()> {
        let script = self.bundle.script();
        if !script.is_empty() {
            page.add_init_script(script).await?;
        }
        if send_cdp && let Some(plan) = &self.plan {
            send_plan_overrides(page, plan, "applying stealth override failed").await?;
        }
        Ok(())
    }

    async fn apply_to_cdp_page(&self, page: &Page) -> Result<(), SeleniumBaseError> {
        if let Some(plan) = &self.plan {
            apply_plan(page, plan).await?;
        } else if let Some(fp) = &self.fingerprint {
            page.apply_fingerprint(fp).await?;
        }
        page.apply_stealth(&self.bundle).await
    }

    #[cfg(feature = "webdriver")]
    async fn apply_to_base_case(&self, base_case: &BaseCase) -> Result<(), SeleniumBaseError> {
        base_case.apply_stealth(&self.bundle).await
    }

    fn apply_to_launch_builder(
        &self,
        base: &LaunchOptions,
        mut builder: seleniumbase_rs::sb_cdp::LaunchOptionsBuilder,
    ) -> seleniumbase_rs::sb_cdp::LaunchOptionsBuilder {
        if let Some(fp) = &self.fingerprint {
            if base.user_agent().is_none()
                && let Some(ua) = fp.user_agent().as_str()
            {
                builder = builder.user_agent(ua);
            }
            if base.lang().is_none()
                && let Some(lang) = fp.locale().as_str()
            {
                builder = builder.lang(lang);
            }
            if base.timezone().is_none()
                && let Some(tz) = fp.timezone().as_str()
            {
                builder = builder.timezone(tz);
            }
            if base.geolocation().is_none()
                && let Some(geo) = fp.geolocation().value()
            {
                builder = builder.geolocation(geo.latitude, geo.longitude, geo.accuracy);
            }
            if base.platform().is_none()
                && let Some(platform) = fp.platform().as_str()
            {
                builder = builder.platform(platform);
            }
        } else if let Some(profile) = &self.profile {
            if base.user_agent().is_none()
                && let Some(ua) = profile.user_agent.as_deref()
            {
                builder = builder.user_agent(ua);
            }
            if base.lang().is_none()
                && let Some(lang) = self.effective_primary_lang()
            {
                builder = builder.lang(lang);
            }
            if base.timezone().is_none()
                && let Some(tz) = profile.timezone.as_deref()
            {
                builder = builder.timezone(tz);
            }
            if base.platform().is_none()
                && let Some(platform) = profile.platform.as_deref()
            {
                builder = builder.platform(platform);
            }
        }
        if let Some(policy) = self.webrtc_policy() {
            builder = builder.webrtc_policy(policy.into());
        }
        if base.worker_overrides().is_none()
            && let Some(fp) = &self.fingerprint
        {
            builder = builder.worker_overrides(worker_overrides_for_fingerprint(fp));
        }
        let worker_script = self.bundle.worker_script();
        if !worker_script.is_empty() {
            builder = builder.worker_init_script(worker_script);
        }
        builder
    }
}

impl Default for StealthLayer {
    /// Returns a balanced stealth layer matching the host desktop OS.
    fn default() -> Self {
        let os = if cfg!(target_os = "macos") {
            OsType::Macos
        } else if cfg!(target_os = "linux") {
            OsType::Linux
        } else {
            OsType::Windows
        };
        let fp = match os {
            OsType::Macos => Fingerprint::macos_desktop(),
            OsType::Linux => Fingerprint::linux_desktop(),
            _ => Fingerprint::windows_desktop(),
        };
        Self::new_with_options(fp, StealthScriptOptions::balanced())
    }
}

/// Target interface for installing initialization scripts on a page.
pub trait PageScriptTarget {
    /// Installs an initialization script that runs on every new document.
    fn add_init_script(
        &self,
        script: &str,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;
}

impl PageScriptTarget for Page {
    async fn add_init_script(&self, script: &str) -> Result<(), SeleniumBaseError> {
        self.execute(INIT_SCRIPT_COMMAND, json!({ "source": script }))
            .await?;
        Ok(())
    }
}

/// Extension methods for applying, capturing, and comparing fingerprints and
/// stealth scripts on a pure CDP [`Page`].
pub trait PageFingerprintExt {
    /// Makes this tab match `fingerprint`, for the documents it loads from now
    /// on.
    fn apply_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Injects a [`ProfileFingerprint`] into the page, applying core CDP
    /// overrides if valid and installing its [`StealthScriptBundle`] on all new
    /// documents.
    fn apply_profile(
        &self,
        profile: &ProfileFingerprint,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Injects a full [`GeneratedFingerprint`] bundle into the page.
    fn apply_generated(
        &self,
        generated: &GeneratedFingerprint,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Installs a compiled [`StealthScriptBundle`] to run on every new document.
    fn apply_stealth(
        &self,
        bundle: &StealthScriptBundle,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Applies a full [`StealthLayer`] (core CDP overrides when present, plus
    /// the layer's [`StealthScriptBundle`]).
    fn apply_stealth_layer(
        &self,
        layer: &StealthLayer,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Queries `Browser.getVersion` on the connected browser and parses the live
    /// [`BrowserVersion`], returning `None` when the browser does not report one.
    fn detect_browser_version(
        &self,
    ) -> impl Future<Output = Result<Option<BrowserVersion>, SeleniumBaseError>> + Send;

    /// Aligns `fingerprint` to the live browser's version from `Browser.getVersion`
    /// before applying it to this tab, returning the applied [`Fingerprint`].
    fn apply_fingerprint_aligned(
        &self,
        fingerprint: &Fingerprint,
    ) -> impl Future<Output = Result<Fingerprint, SeleniumBaseError>> + Send;

    /// Captures the fingerprint the page currently exposes to scripts.
    fn capture_fingerprint(
        &self,
    ) -> impl Future<Output = Result<CapturedFingerprint, SeleniumBaseError>> + Send;

    /// Captures the page's fingerprint and compares it against `expected`.
    fn compare_fingerprint(
        &self,
        expected: &Fingerprint,
    ) -> impl Future<Output = Result<FingerprintComparison, SeleniumBaseError>> + Send;
}

/// Polls all futures concurrently until every one returns `Ok(())` or the first fails.
///
/// Implemented directly with `std::future::poll_fn` so the `client` feature tier builds with zero
/// extra crate dependencies (such as `futures-util`).
async fn try_join_all_unit<F, E>(futures: Vec<F>) -> Result<(), E>
where
    F: Future<Output = Result<(), E>>,
{
    let mut pending: Vec<Option<Pin<Box<F>>>> = futures
        .into_iter()
        .map(|future| Some(Box::pin(future)))
        .collect();
    let mut remaining = pending.len();
    poll_fn(|context| {
        for slot in &mut pending {
            let Some(future) = slot.as_mut() else {
                continue;
            };
            match future.as_mut().poll(context) {
                Poll::Ready(Ok(())) => {
                    *slot = None;
                    remaining -= 1;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        if remaining == 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Applies a precomputed [`StealthPlan`] to a live CDP [`Page`], pipelining independent overrides
/// after the init script and `Network.enable` complete.
async fn apply_plan(page: &Page, plan: &StealthPlan) -> Result<(), SeleniumBaseError> {
    let mut commands = plan.commands();
    for (method, params) in commands.by_ref().take(SEQUENTIAL_PLAN_PREFIX_LEN) {
        page.execute(method, params.clone())
            .await
            .map_err(|error| refused(method, &error))?;
    }
    let overrides: Vec<_> = commands
        .map(|(method, params)| async move {
            page.execute(method, params.clone())
                .await
                .map(|_| ())
                .map_err(|error| refused(method, &error))
        })
        .collect();
    try_join_all_unit(overrides).await?;
    if plan.permission_grant(None).is_none() {
        return Ok(());
    }
    let info = page
        .browser()
        .execute("Target.getTargetInfo", json!({ "targetId": page.id() }))
        .await?;
    let context = info["targetInfo"]["browserContextId"]
        .as_str()
        .map(str::to_owned);
    if let Some(grant) = plan.permission_grant(context.as_deref()) {
        page.browser()
            .execute(PERMISSIONS, grant)
            .await
            .map_err(|error| refused(PERMISSIONS, &error))?;
    }
    Ok(())
}

/// Sends a [`StealthPlan`]'s `Network.enable` followed by its remaining overrides concurrently.
async fn send_plan_overrides(
    page: &dyn PageHandle,
    plan: &StealthPlan,
    failure_message: &'static str,
) -> PluginResult<()> {
    let mut overrides = plan.overrides();
    if let Some((method, params)) = overrides.next() {
        page.send(method, params.clone())
            .await
            .inspect_err(|error| {
                tracing::debug!(method, %error, "{failure_message}");
            })?;
    }
    let concurrent: Vec<_> = overrides
        .map(|(method, params)| async move {
            page.send(method, params.clone())
                .await
                .map(|_| ())
                .inspect_err(|error| {
                    tracing::debug!(method, %error, "{failure_message}");
                })
        })
        .collect();
    try_join_all_unit(concurrent).await
}

impl PageFingerprintExt for Page {
    async fn apply_fingerprint(&self, fingerprint: &Fingerprint) -> Result<(), SeleniumBaseError> {
        let plan = StealthPlan::new(fingerprint);
        apply_plan(self, &plan).await
    }

    async fn apply_profile(&self, profile: &ProfileFingerprint) -> Result<(), SeleniumBaseError> {
        let bundle = StealthScriptBundle::from_profile(profile);
        match profile.to_fingerprint() {
            Ok(fp) => self.apply_fingerprint(&fp).await?,
            Err(error) => {
                tracing::warn!(%error, "profile could not convert to fingerprint; applying script bundle only");
            }
        }
        self.apply_stealth(&bundle).await
    }

    async fn apply_generated(
        &self,
        generated: &GeneratedFingerprint,
    ) -> Result<(), SeleniumBaseError> {
        let bundle = StealthScriptBundle::from_generated(generated);
        self.apply_fingerprint(&generated.fingerprint).await?;
        self.apply_stealth(&bundle).await
    }

    async fn apply_stealth(&self, bundle: &StealthScriptBundle) -> Result<(), SeleniumBaseError> {
        <Self as PageScriptTarget>::add_init_script(self, bundle.script()).await
    }

    async fn apply_stealth_layer(&self, layer: &StealthLayer) -> Result<(), SeleniumBaseError> {
        layer.apply_to_cdp_page(self).await
    }

    async fn detect_browser_version(&self) -> Result<Option<BrowserVersion>, SeleniumBaseError> {
        let value = self
            .browser()
            .execute("Browser.getVersion", json!({}))
            .await?;
        Ok(BrowserVersion::from_cdp_version(&value))
    }

    async fn apply_fingerprint_aligned(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<Fingerprint, SeleniumBaseError> {
        let aligned = match self.detect_browser_version().await {
            Ok(Some(version)) => fingerprint.align_to_version(&version),
            Ok(None) => fingerprint.clone(),
            Err(error) => {
                tracing::debug!(%error, "Browser.getVersion failed during aligned apply; keeping original version");
                fingerprint.clone()
            }
        };
        self.apply_fingerprint(&aligned).await?;
        Ok(aligned)
    }

    async fn capture_fingerprint(&self) -> Result<CapturedFingerprint, SeleniumBaseError> {
        let readings = self.evaluate(&capture_expression()).await?;
        CapturedFingerprint::from_probe(&readings, timestamp())
    }

    async fn compare_fingerprint(
        &self,
        expected: &Fingerprint,
    ) -> Result<FingerprintComparison, SeleniumBaseError> {
        let captured = self.capture_fingerprint().await?;
        Ok(expected.compare_to(&captured.fingerprint))
    }
}

/// Extension methods for applying, capturing, and comparing fingerprints and
/// stealth scripts on a WebDriver [`BaseCase`].
#[cfg(feature = "webdriver")]
pub trait BaseCaseFingerprintExt {
    /// Injects a core [`Fingerprint`]'s stealth script into the active page session.
    fn apply_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Injects a [`ProfileFingerprint`]'s stealth script into the active page session.
    fn apply_profile(
        &self,
        profile: &ProfileFingerprint,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Injects a full [`GeneratedFingerprint`] bundle into the active page session.
    fn apply_generated(
        &self,
        generated: &GeneratedFingerprint,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Injects a compiled [`StealthScriptBundle`] into the active page session.
    fn apply_stealth(
        &self,
        bundle: &StealthScriptBundle,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Injects a [`StealthLayer`]'s script bundle into the active page session.
    fn apply_stealth_layer(
        &self,
        layer: &StealthLayer,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send;

    /// Reads `navigator.userAgent` from the active WebDriver session and parses
    /// the live [`BrowserVersion`].
    fn detect_browser_version(
        &self,
    ) -> impl Future<Output = Result<Option<BrowserVersion>, SeleniumBaseError>> + Send;

    /// Aligns `fingerprint` to the active WebDriver browser's live version before
    /// injecting its stealth script bundle, returning the aligned [`Fingerprint`].
    fn apply_fingerprint_aligned(
        &self,
        fingerprint: &Fingerprint,
    ) -> impl Future<Output = Result<Fingerprint, SeleniumBaseError>> + Send;

    /// Reads what the browser shows the page it has open, as a
    /// [`CapturedFingerprint`].
    fn capture_fingerprint(
        &self,
    ) -> impl Future<Output = Result<CapturedFingerprint, SeleniumBaseError>> + Send;

    /// Captures what the page shows and compares it with `expected`.
    fn compare_fingerprint(
        &self,
        expected: &Fingerprint,
    ) -> impl Future<Output = Result<FingerprintComparison, SeleniumBaseError>> + Send;
}

#[cfg(feature = "webdriver")]
impl BaseCaseFingerprintExt for BaseCase {
    async fn apply_fingerprint(&self, fingerprint: &Fingerprint) -> Result<(), SeleniumBaseError> {
        let bundle = StealthScriptBundle::new(fingerprint);
        self.apply_stealth(&bundle).await
    }

    async fn apply_profile(&self, profile: &ProfileFingerprint) -> Result<(), SeleniumBaseError> {
        let bundle = StealthScriptBundle::from_profile(profile);
        self.apply_stealth(&bundle).await
    }

    async fn apply_generated(
        &self,
        generated: &GeneratedFingerprint,
    ) -> Result<(), SeleniumBaseError> {
        let bundle = StealthScriptBundle::from_generated(generated);
        self.apply_stealth(&bundle).await
    }

    async fn apply_stealth(&self, bundle: &StealthScriptBundle) -> Result<(), SeleniumBaseError> {
        self.execute_script(bundle.script()).await?;
        Ok(())
    }

    async fn apply_stealth_layer(&self, layer: &StealthLayer) -> Result<(), SeleniumBaseError> {
        layer.apply_to_base_case(self).await
    }

    async fn detect_browser_version(&self) -> Result<Option<BrowserVersion>, SeleniumBaseError> {
        let value = self.execute_script("return navigator.userAgent;").await?;
        Ok(value.as_str().and_then(BrowserVersion::parse))
    }

    async fn apply_fingerprint_aligned(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<Fingerprint, SeleniumBaseError> {
        let aligned = match self.detect_browser_version().await {
            Ok(Some(version)) => fingerprint.align_to_version(&version),
            Ok(None) => fingerprint.clone(),
            Err(error) => {
                tracing::debug!(%error, "detecting live WebDriver browser version failed; keeping original version");
                fingerprint.clone()
            }
        };
        self.apply_fingerprint(&aligned).await?;
        Ok(aligned)
    }

    async fn capture_fingerprint(&self) -> Result<CapturedFingerprint, SeleniumBaseError> {
        let readings = self.execute_async_script(&capture_async_script()).await?;
        CapturedFingerprint::from_probe(&readings, timestamp())
    }

    async fn compare_fingerprint(
        &self,
        expected: &Fingerprint,
    ) -> Result<FingerprintComparison, SeleniumBaseError> {
        let captured = self.capture_fingerprint().await?;
        Ok(expected.compare_to(&captured.fingerprint))
    }
}

fn to_api_webrtc_policy(policy: WebRtcPolicy) -> ApiWebRtcPolicy {
    match policy {
        WebRtcPolicy::DisableNonProxiedUdp => ApiWebRtcPolicy::DisableNonProxiedUdp,
        WebRtcPolicy::PublicAndPrivateInterfaces => {
            ApiWebRtcPolicy::DefaultPublicAndPrivateInterfaces
        }
        WebRtcPolicy::PublicInterfaceOnly => ApiWebRtcPolicy::DefaultPublicInterfaceOnly,
    }
}

/// Internal lifecycle adapter wiring stealth launch arguments and per-page
/// script/CDP injection through core's extension host without exposing stealth
/// publicly as a plugin.
#[derive(Clone, Debug)]
enum HookPayload {
    Fingerprint {
        fingerprint: Box<Fingerprint>,
        plan: StealthPlan,
    },
    Layer(Box<StealthLayer>),
}

fn family_for_browser(browser: Browser) -> BrowserFamily {
    match browser {
        Browser::Firefox => BrowserFamily::Firefox,
        Browser::Safari => BrowserFamily::Safari,
        _ => BrowserFamily::Chromium,
    }
}

#[cfg(test)]
fn family_for_fingerprint(fingerprint: &Fingerprint) -> BrowserFamily {
    let browser_type = fingerprint.browser_type();
    if browser_type.is_gecko() {
        BrowserFamily::Firefox
    } else if browser_type.is_webkit() {
        BrowserFamily::Safari
    } else {
        BrowserFamily::Chromium
    }
}

fn payload_disables_pdf_viewer(payload: &HookPayload) -> bool {
    match payload {
        HookPayload::Fingerprint { fingerprint, .. } => !pdf_viewer_enabled(fingerprint),
        HookPayload::Layer(layer) => layer
            .fingerprint()
            .is_some_and(|fp| !pdf_viewer_enabled(fp)),
    }
}

fn populate_firefox_prefs(payload: &HookPayload, prefs: &mut Map<String, Value>) {
    prefs
        .entry("dom.webdriver.enabled".to_owned())
        .or_insert(Value::Bool(false));
    if payload_disables_pdf_viewer(payload) {
        prefs
            .entry("pdfjs.disabled".to_owned())
            .or_insert(Value::Bool(true));
    }

    let (ua, accept_languages, webrtc) = match payload {
        HookPayload::Fingerprint { fingerprint, .. } => {
            let langs = fingerprint
                .languages()
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| fingerprint.locale().as_str())
                .map(str::to_owned);
            (
                fingerprint.user_agent().as_str().map(str::to_owned),
                langs,
                fingerprint.policy().webrtc_policy,
            )
        }
        HookPayload::Layer(layer) => (
            layer.effective_user_agent(),
            layer.effective_accept_languages(),
            layer.webrtc_policy(),
        ),
    };

    if let Some(ua) = ua {
        prefs
            .entry("general.useragent.override".to_owned())
            .or_insert(Value::String(ua));
    }
    if let Some(langs) = accept_languages {
        prefs
            .entry("intl.accept_languages".to_owned())
            .or_insert(Value::String(langs));
    }
    if let Some(policy) = webrtc {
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
            BrowserFamily::Firefox => populate_firefox_prefs(&payload, &mut launch.prefs),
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
        if self.target_family != BrowserFamily::Chromium
            || locked(&self.payload).is_version_pinned()
        {
            return Ok(());
        }
        match browser.send("Browser.getVersion", json!({})).await {
            Ok(value) => {
                if let Some(version) = BrowserVersion::from_cdp_version(&value) {
                    let current = Arc::clone(&locked(&self.payload));
                    let aligned = Arc::new(current.aligned_to_version(&version));
                    *locked(&self.payload) = aligned;
                }
            }
            Err(error) => {
                tracing::debug!(%error, "Browser.getVersion unavailable during stealth hook setup; keeping preset version");
            }
        }
        Ok(())
    }

    async fn on_page_created(&self, page: &dyn PageHandle) -> PluginResult<()> {
        let send_cdp = self.target_family == BrowserFamily::Chromium;
        let payload = Arc::clone(&locked(&self.payload));
        match payload.as_ref() {
            HookPayload::Fingerprint { plan, .. } => {
                let init = plan.init_script();
                if !init.is_empty() {
                    page.add_init_script(init).await?;
                }
                if send_cdp {
                    send_plan_overrides(page, plan, "applying fingerprint override failed").await?;
                }
            }
            HookPayload::Layer(layer) => {
                layer.apply_to_page_handle(page, send_cdp).await?;
            }
        }
        Ok(())
    }
}

fn attach_hook(
    existing: &PluginSet,
    hook: StealthLaunchHook,
) -> Result<PluginSet, SeleniumBaseError> {
    if existing.names().contains(&STEALTH_HOOK_NAME) {
        return Ok(existing.clone());
    }
    Ok(existing
        .clone()
        .with_trusted(hook, &[Capability::Cdp("Browser".into())])?)
}

fn worker_overrides_for_fingerprint(fp: &Fingerprint) -> WorkerOverrides {
    let mut ov = WorkerOverrides::new();
    if let Some(ua) = fp.user_agent().as_str() {
        ov = ov.user_agent(ua);
    }
    if let Some(lang) = fp.locale().as_str() {
        ov = ov.accept_language(lang).locale(lang);
    }
    if let Some(platform) = fp.platform().as_str() {
        ov = ov.platform(platform);
    }
    if let Some(cores) = fp.hardware_concurrency().value() {
        ov = ov.hardware_concurrency(*cores);
    }
    if let Some(tz) = fp.timezone().as_str() {
        ov = ov.timezone_id(tz);
    }
    ov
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

/// Extension methods to layer a [`Fingerprint`] or [`StealthLayer`] onto pure
/// CDP [`LaunchOptions`].
///
/// Explicit caller settings already present on `self` (such as `user_agent`,
/// `lang`, `timezone`, `geolocation`, and `platform`) take precedence over the
/// stealth defaults.
pub trait LaunchOptionsFingerprintExt {
    /// Returns a copy of these launch options layered with `fingerprint`.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if attaching the stealth launch hook or
    /// rebuilding the options fails.
    fn with_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<LaunchOptions, SeleniumBaseError>;

    /// Returns a copy of these launch options layered with a full [`StealthLayer`].
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if attaching the stealth launch hook or
    /// rebuilding the options fails.
    fn with_stealth(&self, layer: &StealthLayer) -> Result<LaunchOptions, SeleniumBaseError>;
}

impl LaunchOptionsFingerprintExt for LaunchOptions {
    fn with_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<LaunchOptions, SeleniumBaseError> {
        let mut builder = self.clone().into_builder();

        if self.user_agent().is_none()
            && let Some(ua) = fingerprint.user_agent().as_str()
        {
            builder = builder.user_agent(ua);
        }
        if self.lang().is_none()
            && let Some(lang) = fingerprint.locale().as_str()
        {
            builder = builder.lang(lang);
        }
        if self.timezone().is_none()
            && let Some(tz) = fingerprint.timezone().as_str()
        {
            builder = builder.timezone(tz);
        }
        if self.geolocation().is_none()
            && let Some(geo) = fingerprint.geolocation().value()
        {
            builder = builder.geolocation(geo.latitude, geo.longitude, geo.accuracy);
        }
        if self.platform().is_none()
            && let Some(platform) = fingerprint.platform().as_str()
        {
            builder = builder.platform(platform);
        }
        if let Some(policy) = fingerprint.policy().webrtc_policy {
            builder = builder.webrtc_policy(policy.into());
        }
        if self.worker_overrides().is_none() {
            builder = builder.worker_overrides(worker_overrides_for_fingerprint(fingerprint));
        }
        let plan = StealthPlan::new(fingerprint);
        let worker_script = plan.worker_script();
        if !worker_script.is_empty() {
            builder = builder.worker_init_script(worker_script);
        }

        let hooks = attach_hook(
            self.plugins(),
            StealthLaunchHook::for_browser_plan(fingerprint.clone(), plan, Browser::Chrome),
        )?;
        builder = builder.plugins(hooks);

        builder.build()
    }

    fn with_stealth(&self, layer: &StealthLayer) -> Result<LaunchOptions, SeleniumBaseError> {
        let mut builder = layer.apply_to_launch_builder(self, self.clone().into_builder());
        let hooks = attach_hook(
            self.plugins(),
            StealthLaunchHook::for_browser_layer(layer.clone(), Browser::Chrome),
        )?;
        builder = builder.plugins(hooks);

        builder.build()
    }
}

/// Extension methods to layer a [`Fingerprint`] or [`StealthLayer`] onto a
/// WebDriver / UC [`BrowserConfig`].
pub trait BrowserConfigFingerprintExt {
    /// Returns a copy of this browser configuration layered with `fingerprint`.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if attaching the stealth launch hook fails.
    fn with_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<BrowserConfig, SeleniumBaseError>;

    /// Returns a copy of this browser configuration layered with `layer`.
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if attaching the stealth launch hook fails.
    fn with_stealth(&self, layer: &StealthLayer) -> Result<BrowserConfig, SeleniumBaseError>;
}

impl BrowserConfigFingerprintExt for BrowserConfig {
    fn with_fingerprint(
        &self,
        fingerprint: &Fingerprint,
    ) -> Result<BrowserConfig, SeleniumBaseError> {
        let mut config = self.clone();
        if config.browser.user_agent.is_none()
            && let Some(ua) = fingerprint.user_agent().value()
        {
            config.browser.user_agent = Some(ua.clone());
        }
        if config.browser.lang.is_none()
            && let Some(lang) = fingerprint.locale().value()
        {
            config.browser.lang = Some(lang.clone());
        }
        if config.browser.kind == Browser::Firefox {
            config.session.bidi = true;
        }
        let hooks = attach_hook(
            config.plugins.set(),
            StealthLaunchHook::for_browser_fingerprint(fingerprint.clone(), config.browser.kind),
        )?;
        config.plugins = hooks.into();
        Ok(config)
    }

    fn with_stealth(&self, layer: &StealthLayer) -> Result<BrowserConfig, SeleniumBaseError> {
        let mut config = self.clone();
        if config.browser.user_agent.is_none() {
            config.browser.user_agent = layer.effective_user_agent();
        }
        if config.browser.lang.is_none() {
            config.browser.lang = layer.effective_primary_lang();
        }
        if config.browser.kind == Browser::Firefox {
            config.session.bidi = true;
        }
        let hooks = attach_hook(
            config.plugins.set(),
            StealthLaunchHook::for_browser_layer(layer.clone(), config.browser.kind),
        )?;
        config.plugins = hooks.into();
        Ok(config)
    }
}

/// The error for a command the browser refused while applying an identity.
fn refused(method: &str, error: &SeleniumBaseError) -> SeleniumBaseError {
    SeleniumBaseError::cdp_driver(format!(
        "applying the fingerprint failed at {method}: {error}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::evasions::{CREDENTIAL_HEADER_METHOD, raw_overrides};
    use crate::client::providers::{EvasionContext, session_registry};
    use crate::identity::fingerprint::{ProxyConfig, Spoof};

    fn methods(identity: &StealthPlan) -> Vec<&str> {
        identity
            .tab_commands()
            .iter()
            .map(|(m, _)| m.as_str())
            .collect()
    }

    #[test]
    fn the_script_comes_first_then_the_network_domain_then_the_overrides() {
        let identity = StealthPlan::new(&Fingerprint::randomized(OsType::Windows, 7));
        let methods = methods(&identity);

        assert_eq!(methods[0], "Page.addScriptToEvaluateOnNewDocument");
        assert_eq!(methods[1], "Network.enable");
        assert!(methods.contains(&"Network.setUserAgentOverride"));
        assert!(methods.contains(&"Emulation.setTimezoneOverride"));
        assert!(methods.contains(&"Emulation.setLocaleOverride"));
    }

    #[test]
    fn the_script_is_the_sessions_and_leaves_plugins_and_connection_to_the_browser() {
        let fingerprint = Fingerprint::randomized(OsType::Windows, 7);
        let identity = StealthPlan::new(&fingerprint);

        let source = identity.tab_commands()[0].1["source"].as_str().unwrap();
        assert_eq!(
            source,
            session_registry().bootstrap(&EvasionContext::new(&fingerprint))
        );
        let owned =
            regex::Regex::new(r"\b(?:plugins|mimeTypes|pdfViewerEnabled|connection)\b").unwrap();
        assert_eq!(owned.find(source), None, "a name Chrome answers for itself");
    }

    #[test]
    fn proxy_credentials_are_never_included_in_stealth_plan() {
        let proxy = ProxyConfig {
            r#type: "http".to_owned(),
            host: "proxy.example.com".to_owned(),
            port: 8080,
            username: Some("alice".to_owned()),
            password: Some("secret".to_owned()),
            save_traffic: false,
        };
        let fp = Fingerprint::builder()
            .proxy(Spoof::Value(proxy))
            .build()
            .expect("valid fingerprint");
        assert!(
            raw_overrides(&fp)
                .iter()
                .any(|(m, _)| m == CREDENTIAL_HEADER_METHOD)
        );
        let plan = StealthPlan::new(&fp);
        assert!(!methods(&plan).contains(&CREDENTIAL_HEADER_METHOD));
    }

    #[test]
    fn with_fingerprint_preserves_caller_overrides() {
        let fp = Fingerprint::randomized(OsType::Windows, 42);
        let base = LaunchOptions::builder()
            .user_agent("Custom/1.0")
            .lang("fr-FR")
            .build()
            .expect("valid base options");
        let layered = base.with_fingerprint(&fp).expect("layers fingerprint");
        assert_eq!(layered.user_agent(), Some("Custom/1.0"));
        assert_eq!(layered.lang(), Some("fr-FR"));
        assert_eq!(layered.timezone(), fp.timezone().as_str());
        assert!(layered.plugins().names().contains(&STEALTH_HOOK_NAME));
    }

    #[test]
    fn with_fingerprint_applies_fingerprint_defaults_when_unset() {
        let fp = Fingerprint::randomized(OsType::Macos, 13);
        let layered = LaunchOptions::default()
            .with_fingerprint(&fp)
            .expect("layers fingerprint");
        assert_eq!(layered.user_agent(), fp.user_agent().as_str());
        assert_eq!(layered.lang(), fp.locale().as_str());
        assert_eq!(layered.timezone(), fp.timezone().as_str());
    }

    #[test]
    fn stealth_layer_initializes_from_fingerprint_profile_and_generated() {
        let fp = Fingerprint::randomized(OsType::Windows, 123);
        let layer = StealthLayer::new(fp);
        assert!(layer.bundle().script().contains("navigator"));
        assert!(layer.fingerprint().is_some());
        assert!(layer.profile().is_some());
        assert!(layer.plan().is_some());

        let rand_layer = StealthLayer::randomized(456);
        assert!(rand_layer.bundle().script().contains("webdriver"));

        let layered_opts = LaunchOptions::default()
            .with_stealth(&rand_layer)
            .expect("layers stealth");
        assert!(layered_opts.plugins().names().contains(&STEALTH_HOOK_NAME));
        assert!(layered_opts.user_agent().is_some());

        let layered_cfg = BrowserConfig::default()
            .with_stealth(&rand_layer)
            .expect("layers browser config");
        assert!(layered_cfg.browser.user_agent.is_some());
    }

    #[test]
    fn stealth_launch_hook_passes_capability_checks_and_sets_clean_args() {
        let layer = StealthLayer::randomized_for(OsType::Macos, 77);
        let hook = StealthLaunchHook::from_layer(layer);
        let meta = hook.metadata();
        assert!(meta.capabilities.covers(&Capability::LaunchArgs));
        assert!(meta.capabilities.covers(&Capability::LaunchNetwork));
        assert!(
            meta.capabilities
                .covers(&Capability::PageScript(HostScope::Everywhere))
        );
        assert!(meta.capabilities.covers(&Capability::Cdp("Network".into())));
        assert!(
            meta.capabilities
                .covers(&Capability::Cdp("Emulation".into()))
        );
        assert!(meta.capabilities.covers(&Capability::Cdp("Page".into())));

        let set = PluginSet::new().with(hook).expect("valid hook set");
        let mut settings = LaunchSettings::default();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(set.before_launch(&mut settings))
            .expect("before_launch passes capability checks");

        assert!(
            settings
                .args
                .iter()
                .any(|a| a == "--disable-blink-features=AutomationControlled")
        );
        assert!(
            !settings
                .prefs
                .contains_key("plugins.always_open_pdf_externally")
        );
        assert!(settings.args.iter().any(|a| a.starts_with("--user-agent=")));
        let lang_arg = settings
            .args
            .iter()
            .find(|a| a.starts_with("--lang="))
            .expect("--lang arg present");
        assert!(!lang_arg.contains(','), "single tag only: {lang_arg}");
        assert!(!lang_arg.contains(";q="), "no q-values: {lang_arg}");
        assert!(settings.webrtc_policy.is_some());
    }

    #[test]
    fn stealth_layer_from_profile_script_options_and_webrtc_mapping() {
        struct RecordingTarget(std::sync::Mutex<Vec<String>>);
        impl PageScriptTarget for RecordingTarget {
            fn add_init_script(
                &self,
                script: &str,
            ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send {
                self.0.lock().unwrap().push(script.to_owned());
                std::future::ready(Ok(()))
            }
        }

        let profile = ProfileFingerprint {
            user_agent: Some("CustomUA/1.0".to_owned()),
            languages: vec!["fr-FR;q=0.9".to_owned()],
            screen_width: Some(1280),
            screen_height: Some(720),
            webrtc_policy: Some(WebRtcPolicy::PublicInterfaceOnly),
            ..ProfileFingerprint::default()
        };

        let layer = StealthLayer::from_profile(profile)
            .with_script_options(&StealthScriptOptions::minimal());
        assert!(layer.fingerprint().is_none());
        assert!(layer.profile().is_some());

        let hook = StealthLaunchHook::from_layer(layer.clone());
        assert_eq!(hook.requirements(), Requirements::empty());
        assert!(hook.per_launch().is_some());

        let mut launch = LaunchSettings::default();
        launch
            .args
            .push("--disable-blink-features=AutomationControlled".to_owned());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(hook.before_launch(&mut launch))
            .expect("before_launch");
        assert_eq!(
            launch
                .args
                .iter()
                .filter(|a| *a == "--disable-blink-features=AutomationControlled")
                .count(),
            1
        );
        assert!(launch.args.iter().any(|a| a == "--user-agent=CustomUA/1.0"));
        assert!(launch.args.iter().any(|a| a == "--lang=fr-FR"));
        assert!(launch.args.iter().any(|a| a == "--window-size=1280,720"));
        assert_eq!(
            launch.webrtc_policy,
            Some(ApiWebRtcPolicy::DefaultPublicInterfaceOnly)
        );

        assert_eq!(
            to_api_webrtc_policy(WebRtcPolicy::DisableNonProxiedUdp),
            ApiWebRtcPolicy::DisableNonProxiedUdp
        );
        assert_eq!(
            to_api_webrtc_policy(WebRtcPolicy::PublicAndPrivateInterfaces),
            ApiWebRtcPolicy::DefaultPublicAndPrivateInterfaces
        );

        let target = RecordingTarget(std::sync::Mutex::new(Vec::new()));
        rt.block_on(layer.inject_script(&target))
            .expect("inject_script");
        assert_eq!(target.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn page_and_base_case_ext_execute_protocol_commands_on_mocked_page() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
            let page = browser.default_page().await.expect("mock page");

            let generated = FingerprintGenerator::new(77).os(OsType::Windows).generate();
            let bundle = StealthScriptBundle::from_generated(&generated);
            let layer = StealthLayer::from_generated(generated.clone());

            page.apply_stealth(&bundle).await.expect("apply_stealth");
            page.apply_profile(&generated.profile)
                .await
                .expect("apply_profile");
            page.apply_fingerprint(&generated.fingerprint)
                .await
                .expect("apply_fingerprint");
            page.apply_generated(&generated)
                .await
                .expect("apply_generated");
            page.apply_stealth_layer(&layer)
                .await
                .expect("apply_stealth_layer");

            let injected = mock.calls_to("Page.addScriptToEvaluateOnNewDocument");
            assert!(
                injected
                    .iter()
                    .filter(|c| c.params["source"] == bundle.script())
                    .count()
                    >= 3
            );
            assert!(injected.len() >= 5);

            #[cfg(feature = "webdriver")]
            {
                let session = seleniumbase_rs::BrowserSession::attach_page(page);
                let sb = BaseCase::with_session(BrowserConfig::default(), session);
                sb.apply_stealth(&bundle)
                    .await
                    .expect("base_case apply_stealth");
                sb.apply_profile(&generated.profile)
                    .await
                    .expect("base_case apply_profile");
                sb.apply_fingerprint(&generated.fingerprint)
                    .await
                    .expect("base_case apply_fingerprint");
                sb.apply_generated(&generated)
                    .await
                    .expect("base_case apply_generated");
                sb.apply_stealth_layer(&layer)
                    .await
                    .expect("base_case apply_stealth_layer");
            }
        });
    }

    #[test]
    fn firefox_and_safari_launch_hooks_respect_engine_capabilities() {
        use seleniumbase_rs::plugin_api::{Engine, HostInfo, LaunchContext, PluginError};

        struct RecordingPage {
            scripts: std::sync::Mutex<Vec<String>>,
            cdp_calls: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait]
        impl PageHandle for RecordingPage {
            fn engine(&self) -> Engine {
                Engine::WebDriver
            }

            async fn send(&self, method: &str, _params: Value) -> PluginResult<Value> {
                self.cdp_calls.lock().unwrap().push(method.to_owned());
                Err(PluginError::unsupported("cdp"))
            }

            async fn add_init_script(&self, source: &str) -> PluginResult<()> {
                self.scripts.lock().unwrap().push(source.to_owned());
                Ok(())
            }

            async fn evaluate(&self, _expression: &str) -> PluginResult<Value> {
                Ok(Value::Null)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let mut ff_base = BrowserConfig::default();
        ff_base.browser.kind = Browser::Firefox;
        let ff_fp = Fingerprint::firefox_desktop();
        let ff_cfg = ff_base
            .with_fingerprint(&ff_fp)
            .expect("layers firefox fingerprint");
        assert!(ff_cfg.session.bidi, "Firefox stealth auto-enables BiDi");
        ff_cfg
            .plugins
            .set()
            .check_with(
                &LaunchContext {
                    engine: Engine::WebDriver,
                    family: BrowserFamily::Firefox,
                    headless: true,
                    connecting: false,
                },
                &HostInfo::webdriver(BrowserFamily::Firefox),
            )
            .expect("Firefox WebDriver host accepts Firefox stealth hook");

        let mut ff_launch = LaunchSettings::default();
        rt.block_on(ff_cfg.plugins.set().before_launch(&mut ff_launch))
            .expect("firefox before_launch");
        assert!(ff_launch.args.is_empty(), "no Chromium flags on Firefox");
        assert!(
            ff_launch.webrtc_policy.is_none(),
            "no Chromium webrtc switch on Firefox"
        );
        assert_eq!(
            ff_launch.prefs.get("dom.webdriver.enabled"),
            Some(&Value::Bool(false))
        );
        assert!(ff_launch.prefs.contains_key("general.useragent.override"));
        assert!(ff_launch.prefs.contains_key("intl.accept_languages"));

        let ff_page = RecordingPage {
            scripts: std::sync::Mutex::new(Vec::new()),
            cdp_calls: std::sync::Mutex::new(Vec::new()),
        };
        let ff_hook = StealthLaunchHook::for_browser_fingerprint(ff_fp, Browser::Firefox);
        rt.block_on(ff_hook.on_page_created(&ff_page))
            .expect("firefox on_page_created");
        assert_eq!(ff_page.scripts.lock().unwrap().len(), 1);
        assert!(ff_page.cdp_calls.lock().unwrap().is_empty());

        let mut safari_base = BrowserConfig::default();
        safari_base.browser.kind = Browser::Safari;
        let safari_fp = Fingerprint::safari_macos();
        let safari_cfg = safari_base
            .with_fingerprint(&safari_fp)
            .expect("layers safari fingerprint");
        assert!(!safari_cfg.session.bidi);
        safari_cfg
            .plugins
            .set()
            .check_with(
                &LaunchContext {
                    engine: Engine::WebDriver,
                    family: BrowserFamily::Safari,
                    headless: false,
                    connecting: false,
                },
                &HostInfo::webdriver(BrowserFamily::Safari),
            )
            .expect("Safari WebDriver host accepts Safari stealth hook");

        let mut safari_launch = LaunchSettings::default();
        rt.block_on(safari_cfg.plugins.set().before_launch(&mut safari_launch))
            .expect("safari before_launch");
        assert!(safari_launch.args.is_empty());
        assert!(safari_launch.prefs.is_empty());
        assert!(safari_launch.webrtc_policy.is_none());

        let safari_page = RecordingPage {
            scripts: std::sync::Mutex::new(Vec::new()),
            cdp_calls: std::sync::Mutex::new(Vec::new()),
        };
        let safari_hook = StealthLaunchHook::for_browser_fingerprint(safari_fp, Browser::Safari);
        rt.block_on(safari_hook.on_page_created(&safari_page))
            .expect("safari on_page_created");
        assert_eq!(safari_page.scripts.lock().unwrap().len(), 1);
        assert!(safari_page.cdp_calls.lock().unwrap().is_empty());

        for browser in [
            Browser::Vivaldi,
            Browser::Brave,
            Browser::Edge,
            Browser::Opera,
        ] {
            assert_eq!(family_for_browser(browser), BrowserFamily::Chromium);
        }
    }

    #[test]
    fn stealth_launch_hook_adapts_unpinned_version_from_live_browser_and_respects_pinned() {
        use seleniumbase_rs::plugin_api::{Engine, PluginError};

        struct FakeBrowser {
            version: Value,
        }

        #[async_trait]
        impl BrowserHandle for FakeBrowser {
            fn engine(&self) -> Engine {
                Engine::Cdp
            }

            fn family(&self) -> BrowserFamily {
                BrowserFamily::Chromium
            }

            async fn send(&self, method: &str, _params: Value) -> PluginResult<Value> {
                if method == "Browser.getVersion" {
                    Ok(self.version.clone())
                } else {
                    Err(PluginError::unsupported(method))
                }
            }
        }

        struct CapturingPage {
            scripts: Mutex<Vec<String>>,
            cdp_calls: Mutex<Vec<(String, Value)>>,
        }

        #[async_trait]
        impl PageHandle for CapturingPage {
            fn engine(&self) -> Engine {
                Engine::Cdp
            }

            async fn send(&self, method: &str, params: Value) -> PluginResult<Value> {
                locked(&self.cdp_calls).push((method.to_owned(), params));
                Ok(Value::Null)
            }

            async fn add_init_script(&self, source: &str) -> PluginResult<()> {
                locked(&self.scripts).push(source.to_owned());
                Ok(())
            }

            async fn evaluate(&self, _expression: &str) -> PluginResult<Value> {
                Ok(Value::Null)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let browser = FakeBrowser {
            version: json!({
                "product": "Chrome/165.0.8250.3",
                "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
            }),
        };

        let unpinned_hook =
            StealthLaunchHook::for_browser_layer(StealthLayer::default(), Browser::Chrome);
        assert!(
            unpinned_hook
                .metadata()
                .capabilities
                .covers(&Capability::Cdp("Browser".into()))
        );
        let page = CapturingPage {
            scripts: Mutex::new(Vec::new()),
            cdp_calls: Mutex::new(Vec::new()),
        };
        rt.block_on(async {
            unpinned_hook
                .on_browser(&browser)
                .await
                .expect("on_browser aligns unpinned layer");
            unpinned_hook
                .on_page_created(&page)
                .await
                .expect("on_page_created applies aligned layer");
        });
        let cdp_calls = locked(&page.cdp_calls).clone();
        let ua_override = cdp_calls
            .iter()
            .find(|(method, _)| method == "Network.setUserAgentOverride")
            .expect("Network.setUserAgentOverride must be sent");
        let applied_ua = ua_override.1["userAgent"]
            .as_str()
            .expect("userAgent string");
        assert!(
            applied_ua.contains("Chrome/165.0.0.0"),
            "expected live Chrome 165 UA, got {applied_ua}"
        );
        let script = locked(&page.scripts).first().cloned().expect("init script");
        assert!(
            script.contains("165"),
            "init script should carry aligned major"
        );

        let pinned_fp = Fingerprint::randomized_with_major(OsType::Macos, 7, 150);
        let pinned_hook = StealthLaunchHook::for_browser_fingerprint(pinned_fp, Browser::Chrome);
        let pinned_page = CapturingPage {
            scripts: Mutex::new(Vec::new()),
            cdp_calls: Mutex::new(Vec::new()),
        };
        rt.block_on(async {
            pinned_hook
                .on_browser(&browser)
                .await
                .expect("on_browser respects pin");
            pinned_hook
                .on_page_created(&pinned_page)
                .await
                .expect("on_page_created applies pinned fp");
        });
        let pinned_calls = locked(&pinned_page.cdp_calls).clone();
        let pinned_ua = pinned_calls
            .iter()
            .find(|(method, _)| method == "Network.setUserAgentOverride")
            .and_then(|(_, params)| params["userAgent"].as_str())
            .expect("pinned userAgent");
        assert!(
            pinned_ua.contains("Chrome/150.0.0.0"),
            "explicitly pinned major must not be overwritten: {pinned_ua}"
        );
    }

    #[test]
    fn page_apply_fingerprint_aligned_syncs_to_live_browser_version() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let (browser, mock) = seleniumbase_rs::sb_cdp::Browser::new_mocked();
            mock.reply(
                "Browser.getVersion",
                json!({ "product": "Chrome/160.0.8190.12" }),
            );
            let page = browser.default_page().await.expect("mock page");
            let detected = page
                .detect_browser_version()
                .await
                .expect("detect version")
                .expect("parsed version");
            assert_eq!(detected.major, 160);
            assert_eq!(detected.full.as_deref(), Some("160.0.8190.12"));

            let preset = Fingerprint::macos_desktop();
            let applied = page
                .apply_fingerprint_aligned(&preset)
                .await
                .expect("apply aligned");
            assert_eq!(applied.core_version(), Some(160));
            assert!(
                applied
                    .user_agent()
                    .as_str()
                    .is_some_and(|ua| ua.contains("Chrome/160.0.0.0"))
            );

            let minimal = StealthLayer::minimal(OsType::Macos, 11)
                .align_to_browser_version("Chrome/165.0.8250.3");
            assert_eq!(
                minimal.fingerprint().and_then(Fingerprint::core_version),
                Some(165)
            );
        });
    }

    #[test]
    fn mobile_persona_disables_browser_pdf_viewer_at_launch() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let android = Fingerprint::android_mobile();
        let chrome_hook =
            StealthLaunchHook::for_browser_fingerprint(android.clone(), Browser::Chrome);
        assert!(
            chrome_hook
                .metadata()
                .capabilities
                .covers(&Capability::LaunchPrefs)
        );
        let chrome_set = PluginSet::new()
            .with_trusted(chrome_hook, &[Capability::Cdp("Browser".into())])
            .expect("trusted chrome hook");
        let mut chrome_launch = LaunchSettings::default();
        rt.block_on(chrome_set.before_launch(&mut chrome_launch))
            .expect("chrome before_launch");
        assert_eq!(
            chrome_launch
                .prefs
                .get("plugins.always_open_pdf_externally"),
            Some(&Value::Bool(true))
        );

        let ff_hook = StealthLaunchHook::for_browser_fingerprint(android, Browser::Firefox);
        let ff_set = PluginSet::new().with(ff_hook).expect("firefox hook");
        let mut ff_launch = LaunchSettings::default();
        rt.block_on(ff_set.before_launch(&mut ff_launch))
            .expect("firefox before_launch");
        assert_eq!(
            ff_launch.prefs.get("pdfjs.disabled"),
            Some(&Value::Bool(true))
        );
    }
}
