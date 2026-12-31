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

#[cfg(feature = "webdriver")]
use seleniumbase_rs::BaseCase;
use seleniumbase_rs::BrowserConfig;
use seleniumbase_rs::error::SeleniumBaseError;
use seleniumbase_rs::sb_cdp::{LaunchOptions, Page};
use serde_json::json;

pub use self::layer::StealthLayer;
use self::plan::apply_plan;
pub use self::plan::{
    PageScriptTarget, StealthPlan, client_hints_strip_rule, client_hints_strip_rules,
};
use crate::client::script::StealthScriptBundle;
#[cfg(feature = "webdriver")]
use crate::identity::capture::capture_async_script;
use crate::identity::capture::{CapturedFingerprint, capture_expression, timestamp};
use crate::identity::fingerprint::{
    BrowserVersion, Fingerprint, FingerprintComparison, GeneratedFingerprint, ProfileFingerprint,
};

#[cfg(test)]
use seleniumbase_rs::browser::config::Browser;
#[cfg(test)]
use seleniumbase_rs::plugin_api::BrowserFamily;

#[cfg(test)]
use self::launch::{STEALTH_HOOK_NAME, StealthLaunchHook};
#[cfg(test)]
use self::plan::family_for_browser;
#[cfg(test)]
use crate::identity::fingerprint::OsType;

mod firefox;
mod launch;
mod layer;
mod layer_fields;
mod plan;

#[cfg(test)]
mod tests;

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

    /// Applies any stealth input convertible into a [`StealthLayer`] (including
    /// [`StealthLayer`], `&StealthLayer`, [`Fingerprint`], [`ProfileFingerprint`],
    /// [`GeneratedFingerprint`], [`StealthScriptBundle`], or `StealthPreset` with
    /// feature `network`) to this tab.
    fn apply_stealth(
        &self,
        stealth: impl Into<StealthLayer>,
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

    fn apply_stealth(
        &self,
        stealth: impl Into<StealthLayer>,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send {
        let layer = stealth.into();
        async move { layer.apply_to_cdp_page(self).await }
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

    /// Applies any stealth input convertible into a [`StealthLayer`] (including
    /// [`StealthLayer`], `&StealthLayer`, [`Fingerprint`], [`ProfileFingerprint`],
    /// [`GeneratedFingerprint`], [`StealthScriptBundle`], or `StealthPreset` with
    /// feature `network`) to the active page session.
    fn apply_stealth(
        &self,
        stealth: impl Into<StealthLayer>,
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

    fn apply_stealth(
        &self,
        stealth: impl Into<StealthLayer>,
    ) -> impl Future<Output = Result<(), SeleniumBaseError>> + Send {
        let layer = stealth.into();
        async move { layer.apply_to_base_case(self).await }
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

    /// Returns a copy of these launch options layered with any value convertible into a
    /// [`StealthLayer`] (such as [`StealthLayer`], `&StealthLayer`, [`Fingerprint`],
    /// [`ProfileFingerprint`], [`GeneratedFingerprint`], or `StealthPreset` with feature
    /// `network`).
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if attaching the stealth launch hook or
    /// rebuilding the options fails.
    fn with_stealth(
        &self,
        layer: impl Into<StealthLayer>,
    ) -> Result<LaunchOptions, SeleniumBaseError>;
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

    /// Returns a copy of this browser configuration layered with any value convertible into a
    /// [`StealthLayer`].
    ///
    /// # Errors
    ///
    /// Returns [`SeleniumBaseError`] if attaching the stealth launch hook fails.
    fn with_stealth(
        &self,
        layer: impl Into<StealthLayer>,
    ) -> Result<BrowserConfig, SeleniumBaseError>;
}
