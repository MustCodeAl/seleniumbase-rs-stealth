//! Curated prelude for ergonomic imports across core and stealth layers.
//!
//! Importing `seleniumbase_rs_stealth::prelude::*` brings the core
//! [`seleniumbase_rs::prelude`] types (sessions, configuration builders,
//! selectors, error remediation, retry policy, and `tokio`) into scope alongside
//! the stealth identity, client masking, proxy, session, and wire types enabled
//! by your Cargo features:
//!
//! ```
//! use seleniumbase_rs_stealth::prelude::*;
//!
//! let fp = Fingerprint::randomized(OsType::Macos, 42);
//! assert!(fp.user_agent().as_str().is_some());
//! assert_eq!(
//!     Locale::accept_language_list(&["de-DE", "en-US"]).as_deref(),
//!     Some("de-DE,en-US;q=0.9")
//! );
//! ```

#[doc(inline)]
pub use seleniumbase_rs::prelude::{
    AccessibilityImpact, AccessibilityOptions, AccessibilityOptionsBuilder, AccessibilityReport,
    AccessibilitySource, AccessibilityViolation, AssertionApi, Browser, BrowserApi, BrowserConfig,
    BrowserConfigBuilder, BrowserKind, By, Captcha, CaptchaApi, CdpBrowser, ColorScheme, Cookie,
    Cookies, DriverError, DriverErrorKind, DriverMode, ElementApi, Emulation, ErrorKind,
    ErrorRemediation, FirefoxBidiBrowser, FirefoxBidiOptions, FirefoxBidiOptionsBuilder,
    HarExportFormat, ImageFormat, Key, Keys, LaunchOptions, LaunchOptionsBuilder, LoadState,
    Locator, MediaOptions, MediaType, NetworkResponseEvent, NetworkState, NetworkThrottle, Page,
    PdfOptions, Proxy, ProxyPreset, ReducedMotion, ResilientLocator, Result, ResultExt,
    RetryPolicy, RoleOptions, RunSettings, RunSettingsBuilder, SameSite, ScreenshotApi,
    ScreenshotOptions, SelectBy, Selector, SelectorRef, SeleniumBaseError, SolveOptions, Solved,
    Storage, TextMatch, TlsSettings, WcagLevel, Window, install_panic_hook, run_cdp_test, tokio,
};
#[cfg(feature = "webdriver")]
#[doc(inline)]
pub use seleniumbase_rs::prelude::{BaseCase, BrowserSession, Element, run_browser_test};

#[doc(inline)]
pub use crate::fingerprint;
#[doc(inline)]
pub use crate::identity::fingerprint::randomize::Locale;
#[doc(inline)]
pub use crate::identity::{
    BrowserVersion, CapturedFingerprint, Fingerprint, FingerprintBuilder, FingerprintGenerator,
    GeneratedFingerprint, OsType, ProfileFingerprint, Spoof, StealthPolicy, UserAgentInfo,
    audit_coherence,
};

#[cfg(all(feature = "client", feature = "webdriver"))]
#[doc(inline)]
pub use crate::client::BaseCaseFingerprintExt;
#[cfg(feature = "client")]
#[doc(inline)]
pub use crate::client::{
    BrowserConfigFingerprintExt, LaunchOptionsFingerprintExt, PageFingerprintExt, PageScriptTarget,
    StealthLayer, StealthPlan, StealthScriptBundle, StealthScriptOptions,
};

#[cfg(feature = "network-spec")]
#[doc(inline)]
pub use crate::network::{CountryCode, LocaleExt, ProxyPool, ProxyRoute, StaticGeoResolver};

#[cfg(feature = "session")]
#[doc(inline)]
pub use crate::network::ProxySwitch;
#[cfg(feature = "session")]
#[doc(inline)]
pub use crate::session::{
    CaptchaPuzzleSolver, CdpFetch, CdpSession, CdpSessionBuilder, CookieJar, Identity,
    MitigationPolicy, ProtectionVendor, PuzzleChallenge, PuzzleResolution, PuzzleTarget,
    SessionError, SessionEvent,
};

#[cfg(feature = "network")]
#[doc(inline)]
pub use crate::network::{Http3Mode, MitmOptions, MitmProxy, WireFormat, WireFormatBuilder};
#[cfg(feature = "network")]
#[doc(inline)]
pub use crate::session::{
    HttpError, HttpFetch, HttpSession, HttpSessionOptions, HybridError, HybridFetch, HybridSession,
    HybridSessionBuilder, RedirectTargetPolicy,
};

#[cfg(feature = "http3")]
#[doc(inline)]
pub use crate::network::{Http3Client, Http3Options, Http3Pool};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_core_items_resolve_without_collisions() {
        let fp = Fingerprint::randomized(OsType::Macos, 42);
        assert!(fp.user_agent().as_str().is_some());
        let preset = fingerprint!(macos);
        assert!(preset.user_agent().as_str().is_some());
        assert_eq!(
            Locale::accept_language_list(&["en-US", "en"]).as_deref(),
            Some("en-US,en;q=0.9")
        );
        let _opts = LaunchOptions::default();
        let _cfg = BrowserConfig::default();
        let _err: Result<()> = Err(SeleniumBaseError::stealth("check"));
    }

    #[cfg(feature = "client")]
    #[test]
    fn client_items_resolve_from_prelude() {
        let layer = StealthLayer::randomized_for(OsType::Windows, 7);
        let _opts = LaunchOptions::default()
            .with_stealth(&layer)
            .expect("layers stealth");
        let _cfg = BrowserConfig::default()
            .with_stealth(&layer)
            .expect("layers browser config");
        let _bundle = StealthScriptBundle::from_profile_with(
            layer.profile().expect("profile"),
            &StealthScriptOptions::balanced(),
        );
        let _plan = StealthPlan::new(layer.fingerprint().expect("fingerprint"));
    }

    #[cfg(all(feature = "client", feature = "webdriver"))]
    #[test]
    fn webdriver_extension_trait_resolves_from_prelude() {
        fn assert_ext<T: BaseCaseFingerprintExt>() {}
        assert_ext::<BaseCase>();
    }

    #[cfg(feature = "network-spec")]
    #[test]
    fn network_spec_items_resolve_from_prelude() {
        let code = CountryCode::try_new("DE").expect("valid country");
        let locale = Locale::for_country(code).expect("DE locale");
        assert_eq!(locale.tag, "de-DE");
        let _resolver = StaticGeoResolver;
    }

    #[cfg(feature = "session")]
    #[test]
    fn session_items_resolve_from_prelude() {
        let _builder = CdpSession::builder();
        let jar = CookieJar::new();
        assert!(jar.is_empty());
        let policy = MitigationPolicy::default();
        assert!(policy.max_challenge_attempts > 0);
        let vendor = ProtectionVendor::Cloudflare;
        assert!(matches!(vendor, ProtectionVendor::Cloudflare));
    }

    #[cfg(feature = "network")]
    #[test]
    fn network_items_resolve_from_prelude() {
        let wire = WireFormat::builder()
            .build()
            .expect("default wire format builds");
        assert!(wire.source().contains("custom"));
        let _mitm = MitmOptions::default();
        let _http =
            HttpSessionOptions::default().redirect_target_policy(RedirectTargetPolicy::PublicOnly);
        let _hybrid = HybridSession::builder();
    }

    #[cfg(feature = "http3")]
    #[test]
    fn http3_items_resolve_from_prelude() {
        let default_opts = Http3Options::new();
        let custom_opts = Http3Options::new().profile("chrome-156-macos");
        assert_ne!(default_opts, custom_opts);
    }
}
