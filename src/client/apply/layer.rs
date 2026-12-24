#[cfg(feature = "webdriver")]
use seleniumbase_rs::BaseCase;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::plugin_api::{PageHandle, Result as PluginResult};
use seleniumbase_rs::sb_cdp::{LaunchOptions, LaunchOptionsBuilder, Page, Rule};

use super::firefox::{FirefoxBidiInput, RuntimeOverrideChannel, firefox_oscpu_for_fingerprint};
#[cfg(test)]
use super::plan::family_for_fingerprint;
use super::plan::{
    PageScriptTarget, StealthPlan, apply_plan, client_hints_strip_rule, client_hints_strip_rules,
    send_plan_overrides, worker_overrides_for_fingerprint,
};
use crate::client::evasions::{launch_args, pdf_viewer_enabled};
use crate::client::script::{StealthScriptBundle, StealthScriptOptions};
use crate::identity::fingerprint::randomize::gecko_oscpu;
use crate::identity::fingerprint::{
    BrowserType, BrowserVersion, ColorScheme, Fingerprint, FingerprintGenerator,
    GeneratedFingerprint, Geolocation, OsType, ProfileFingerprint, Spoof, WebRtcPolicy,
};

/// Complete stealth layer combining launch configuration, CDP protocol
/// overrides, and a selective [`StealthScriptBundle`].
///
/// Apply a `StealthLayer` to a launch configuration with
/// [`super::LaunchOptionsFingerprintExt::with_stealth`] or
/// [`super::BrowserConfigFingerprintExt::with_stealth`], or directly to an open page
/// via [`super::PageFingerprintExt::apply_stealth_layer`],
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

impl From<Fingerprint> for StealthLayer {
    fn from(fingerprint: Fingerprint) -> Self {
        Self::new(fingerprint)
    }
}

impl StealthLayer {
    /// Whether the layer's fingerprint hides the built-in PDF viewer (mobile personas).
    pub(super) fn disables_pdf_viewer(&self) -> bool {
        self.fingerprint
            .as_ref()
            .is_some_and(|fp| !pdf_viewer_enabled(fp))
    }

    /// Creates a stealth layer from a core [`Fingerprint`].
    #[must_use]
    pub fn new(fingerprint: Fingerprint) -> Self {
        let fingerprint = fingerprint.resolved_mimics_owned();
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
        let fingerprint = fingerprint.resolved_mimics_owned();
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

    pub(crate) fn effective_platform(&self) -> Option<String> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.platform.as_deref())
            .filter(|platform| !platform.is_empty())
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.platform().as_str())
                    .filter(|platform| !platform.is_empty())
            })
            .map(str::to_owned)
    }

    pub(crate) fn effective_oscpu(&self) -> Option<String> {
        if let Some(oscpu) = self
            .profile
            .as_ref()
            .and_then(|profile| profile.oscpu.as_deref())
            .filter(|oscpu| !oscpu.is_empty())
        {
            return Some(oscpu.to_owned());
        }
        if let Some(fp) = &self.fingerprint {
            return firefox_oscpu_for_fingerprint(fp);
        }
        self.profile.as_ref().and_then(|profile| {
            let is_gecko = profile.browser.is_some_and(BrowserType::is_gecko);
            is_gecko
                .then(|| gecko_oscpu(profile.os.unwrap_or(OsType::Windows)))
                .flatten()
                .map(str::to_owned)
        })
    }

    pub(crate) fn effective_build_id(&self) -> Option<String> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.build_id.as_deref())
            .filter(|build_id| !build_id.is_empty())
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.build_id().as_str())
                    .filter(|build_id| !build_id.is_empty())
            })
            .map(str::to_owned)
    }

    pub(crate) fn effective_timezone(&self) -> Option<String> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.timezone().as_str())
            .filter(|tz| !tz.is_empty())
            .or_else(|| {
                self.profile
                    .as_ref()
                    .and_then(|profile| profile.timezone.as_deref())
                    .filter(|tz| !tz.is_empty())
            })
            .map(str::to_owned)
    }

    pub(crate) fn effective_geolocation(&self) -> Option<Geolocation> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.geolocation().value().cloned())
    }

    pub(crate) fn effective_geolocation_spoof(&self) -> Option<&Spoof<Geolocation>> {
        self.fingerprint.as_ref().map(Fingerprint::geolocation)
    }

    pub(crate) fn effective_color_scheme(&self) -> Option<ColorScheme> {
        self.profile
            .as_ref()
            .and_then(|profile| profile.color_scheme)
            .or_else(|| {
                self.fingerprint
                    .as_ref()
                    .and_then(|fp| fp.media_features().value().map(|mf| mf.color_scheme))
            })
    }

    #[cfg(test)]
    pub(crate) fn target_browser_family(&self) -> seleniumbase_rs::plugin_api::BrowserFamily {
        self.fingerprint.as_ref().map_or(
            seleniumbase_rs::plugin_api::BrowserFamily::Chromium,
            family_for_fingerprint,
        )
    }

    pub(super) async fn apply_to_page_handle(
        &self,
        page: &dyn PageHandle,
        channel: RuntimeOverrideChannel,
    ) -> PluginResult<()> {
        let script = self.bundle.script();
        if !script.is_empty() {
            page.add_init_script(script).await?;
        }
        match channel {
            RuntimeOverrideChannel::ChromiumCdp => {
                if let Some(plan) = &self.plan {
                    send_plan_overrides(page, plan, "applying stealth override failed").await?;
                }
            }
            RuntimeOverrideChannel::FirefoxBidi => {
                let input = FirefoxBidiInput::new(
                    self.effective_geolocation(),
                    self.effective_primary_lang(),
                    self.effective_timezone(),
                );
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
        Ok(())
    }

    pub(super) async fn apply_to_cdp_page(&self, page: &Page) -> Result<(), SeleniumBaseError> {
        if let Some(plan) = &self.plan {
            apply_plan(page, plan).await?;
        } else if let Some(fp) = &self.fingerprint {
            apply_plan(page, &StealthPlan::new(fp)).await?;
        }
        self.inject_script(page).await
    }

    #[cfg(feature = "webdriver")]
    pub(super) async fn apply_to_base_case(
        &self,
        base_case: &BaseCase,
    ) -> Result<(), SeleniumBaseError> {
        base_case.execute_script(self.bundle.script()).await?;
        Ok(())
    }

    pub(super) fn apply_to_launch_builder(
        &self,
        base: &LaunchOptions,
        mut builder: LaunchOptionsBuilder,
    ) -> LaunchOptionsBuilder {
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
        if self.should_strip_client_hints() {
            builder = builder.fallback_intercept_rule(client_hints_strip_rule());
        }
        builder
    }

    /// Returns the fallback interception rules used to strip Client Hints wire
    /// headers when this layer disables Client Hints (`Spoof::Off`).
    #[must_use]
    pub fn client_hints_strip_rules(&self) -> Vec<Rule> {
        if self.should_strip_client_hints() {
            client_hints_strip_rules()
        } else {
            Vec::new()
        }
    }

    fn should_strip_client_hints(&self) -> bool {
        self.fingerprint
            .as_ref()
            .is_some_and(|fp| fp.client_hints().is_off())
            || self
                .profile
                .as_ref()
                .is_some_and(|profile| profile.client_hints_disabled)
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
