use std::borrow::Cow;

#[cfg(feature = "webdriver")]
use seleniumbase_rs::BaseCase;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{Page, Rule};

use super::plan::{
    PageScriptTarget, StealthPlan, apply_plan, apply_plan_overrides, client_hints_strip_rules,
    worker_overrides_for_fingerprint,
};
use crate::client::evasions::pdf_viewer_enabled;
use crate::client::script::{StealthScriptBundle, StealthScriptOptions};
use crate::identity::fingerprint::{
    BrowserVersion, Fingerprint, FingerprintGenerator, GeneratedFingerprint, OsType,
    ProfileFingerprint, WebRtcPolicy,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScriptSource {
    Bundle,
    Plan,
}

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
    pub(super) bundle: StealthScriptBundle,
    pub(super) plan: Option<StealthPlan>,
    pub(super) fingerprint: Option<Fingerprint>,
    pub(super) profile: Option<ProfileFingerprint>,
    pub(super) script_options: Option<StealthScriptOptions>,
    pub(super) script_source: ScriptSource,
}

impl From<&StealthLayer> for StealthLayer {
    fn from(layer: &StealthLayer) -> Self {
        layer.clone()
    }
}

impl From<Fingerprint> for StealthLayer {
    fn from(fingerprint: Fingerprint) -> Self {
        Self::new(fingerprint)
    }
}

impl From<&Fingerprint> for StealthLayer {
    fn from(fingerprint: &Fingerprint) -> Self {
        Self::new(fingerprint.clone())
    }
}

impl From<ProfileFingerprint> for StealthLayer {
    fn from(profile: ProfileFingerprint) -> Self {
        Self::from_profile(profile)
    }
}

impl From<&ProfileFingerprint> for StealthLayer {
    fn from(profile: &ProfileFingerprint) -> Self {
        Self::from_profile(profile.clone())
    }
}

impl From<GeneratedFingerprint> for StealthLayer {
    fn from(generated: GeneratedFingerprint) -> Self {
        Self::from_generated(generated)
    }
}

impl From<&GeneratedFingerprint> for StealthLayer {
    fn from(generated: &GeneratedFingerprint) -> Self {
        Self::from_generated(generated.clone())
    }
}

impl From<StealthScriptBundle> for StealthLayer {
    fn from(bundle: StealthScriptBundle) -> Self {
        Self::from_bundle(bundle)
    }
}

impl From<&StealthScriptBundle> for StealthLayer {
    fn from(bundle: &StealthScriptBundle) -> Self {
        Self::from_bundle(bundle.clone())
    }
}

fn host_desktop_fingerprint() -> Fingerprint {
    if cfg!(target_os = "macos") {
        Fingerprint::macos_desktop()
    } else if cfg!(target_os = "linux") {
        Fingerprint::linux_desktop()
    } else {
        Fingerprint::windows_desktop()
    }
}

#[cfg(feature = "network")]
impl From<crate::network::policy::StealthPreset> for StealthLayer {
    fn from(preset: crate::network::policy::StealthPreset) -> Self {
        let options = match preset {
            crate::network::policy::StealthPreset::Fast => StealthScriptOptions::minimal(),
            crate::network::policy::StealthPreset::Balanced => StealthScriptOptions::balanced(),
            crate::network::policy::StealthPreset::Strict => StealthScriptOptions::strict(),
        };
        Self::new_with_options(host_desktop_fingerprint(), options)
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
            script_source: ScriptSource::Bundle,
        }
    }

    /// Creates an internal plan-backed layer (used by `LaunchOptions::with_fingerprint` and
    /// `BrowserConfig::with_fingerprint` so `StealthLaunchHook` holds a single unified payload).
    #[must_use]
    pub(super) fn from_plan(fingerprint: Fingerprint, plan: StealthPlan) -> Self {
        let fingerprint = fingerprint.resolved_mimics_owned();
        let bundle = StealthScriptBundle::from_raw(
            plan.init_script().to_owned(),
            plan.worker_script().to_owned(),
        );
        Self {
            bundle,
            plan: Some(plan),
            fingerprint: Some(fingerprint),
            profile: None,
            script_options: None,
            script_source: ScriptSource::Plan,
        }
    }

    /// Creates a stealth layer from a [`ProfileFingerprint`], transferring all valid profile
    /// settings into a core [`Fingerprint`] and [`StealthPlan`] alongside the compiled script
    /// bundle.
    #[must_use]
    pub fn from_profile(profile: ProfileFingerprint) -> Self {
        let bundle = StealthScriptBundle::from_profile(&profile);
        let fingerprint = match profile.to_fingerprint() {
            Ok(fp) => Some(fp.resolved_mimics_owned()),
            Err(error) => {
                tracing::debug!(
                    %error,
                    "profile did not convert to a strict Fingerprint; keeping script-only StealthLayer"
                );
                None
            }
        };
        let plan = fingerprint.as_ref().map(StealthPlan::new);
        Self {
            bundle,
            plan,
            fingerprint,
            profile: Some(profile),
            script_options: None,
            script_source: ScriptSource::Bundle,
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
            script_source: ScriptSource::Bundle,
        }
    }

    /// Creates a script-only stealth layer from a compiled [`StealthScriptBundle`].
    #[must_use]
    pub fn from_bundle(bundle: StealthScriptBundle) -> Self {
        Self {
            bundle,
            plan: None,
            fingerprint: None,
            profile: None,
            script_options: None,
            script_source: ScriptSource::Bundle,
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
            script_source: ScriptSource::Bundle,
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
            script_source: ScriptSource::Bundle,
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

    /// Creates a strict stealth layer for `os` seeded by `seed` with all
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
        self.script_source = ScriptSource::Bundle;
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
        let plan = fingerprint.as_ref().map(StealthPlan::new);
        let (fingerprint, plan) = match (self.script_source, fingerprint, plan) {
            (ScriptSource::Plan, Some(fp), Some(plan)) => return Self::from_plan(fp, plan),
            (_, fp, p) => (fp, p),
        };
        let profile = self
            .profile
            .as_ref()
            .map(|profile| profile.align_to_version(version))
            .or_else(|| {
                fingerprint
                    .as_ref()
                    .map(ProfileFingerprint::from_fingerprint)
            });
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
            script_source: self.script_source,
        }
    }

    /// Returns a copy of this layer aligned to browser `major`.
    #[must_use]
    pub fn align_to_major(&self, major: u32) -> Self {
        BrowserVersion::align_major(self, major, Self::align_to_version)
    }

    /// Returns the compiled stealth script bundle.
    #[must_use]
    pub const fn bundle(&self) -> &StealthScriptBundle {
        &self.bundle
    }

    /// Returns the core CDP [`StealthPlan`] if this layer has a core fingerprint.
    #[must_use]
    pub const fn plan(&self) -> Option<&StealthPlan> {
        self.plan.as_ref()
    }

    /// Returns the profile fingerprint if available.
    #[must_use]
    pub const fn profile(&self) -> Option<&ProfileFingerprint> {
        self.profile.as_ref()
    }

    /// Returns the core fingerprint if available.
    #[must_use]
    pub const fn fingerprint(&self) -> Option<&Fingerprint> {
        self.fingerprint.as_ref()
    }

    /// Returns the configured selective [`StealthScriptOptions`], if any.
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

    pub(super) async fn apply_to_cdp_page(&self, page: &Page) -> Result<(), SeleniumBaseError> {
        let inject_bundle = !self.bundle.script().is_empty();
        if inject_bundle {
            self.inject_script(page).await?;
        }
        let fallback_worker_script = if let Some(plan) = &self.plan {
            if inject_bundle {
                apply_plan_overrides(page, plan).await?;
                None
            } else {
                apply_plan(page, plan).await?;
                (!plan.worker_script().is_empty()).then(|| Cow::Borrowed(plan.worker_script()))
            }
        } else if let Some(fp) = &self.fingerprint {
            let plan = StealthPlan::new(fp);
            if inject_bundle {
                apply_plan_overrides(page, &plan).await?;
                None
            } else {
                apply_plan(page, &plan).await?;
                (!plan.worker_script().is_empty())
                    .then(|| Cow::Owned(plan.worker_script().to_owned()))
            }
        } else {
            None
        };
        if let Some(fp) = &self.fingerprint {
            page.browser()
                .set_worker_overrides(worker_overrides_for_fingerprint(fp))
                .await?;
        }
        let worker_script = if !self.bundle.worker_script().is_empty() {
            self.bundle.worker_script()
        } else {
            fallback_worker_script.as_deref().unwrap_or_default()
        };
        if !worker_script.is_empty() {
            page.browser().add_worker_init_script(worker_script).await?;
        }
        Ok(())
    }

    #[cfg(feature = "webdriver")]
    pub(super) async fn apply_to_base_case(
        &self,
        base_case: &BaseCase,
    ) -> Result<(), SeleniumBaseError> {
        base_case.execute_script(self.bundle.script()).await?;
        Ok(())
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

    pub(super) fn should_strip_client_hints(&self) -> bool {
        self.fingerprint.as_ref().is_some_and(|fp| {
            fp.client_hints().is_off()
                || !fp.browser_type().is_chromium()
                || fp.os_type() == OsType::Ios
        }) || self.profile.as_ref().is_some_and(|profile| {
            profile.client_hints_disabled
                || profile.browser.is_some_and(|b| !b.is_chromium())
                || profile.os == Some(OsType::Ios)
        })
    }
}

impl Default for StealthLayer {
    /// Returns a balanced stealth layer matching the host desktop OS.
    fn default() -> Self {
        Self::new_with_options(host_desktop_fingerprint(), StealthScriptOptions::balanced())
    }
}
